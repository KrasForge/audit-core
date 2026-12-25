"""HTTP & sabotage tests for BASANOS-102 endpoints on basanos-mcp (:8350).

Covers:
* ``GET /v1/findings/{finding_id}/digest`` (Modulo upstream ArtifactDrift check)
* ``POST /v1/validate`` (Praxis RemoteValidator + direct receipt validation
  against the OIKOS-205 ``trusted_keys.json`` ring)
* Auth enforcement via existing Bearer + mTLS middleware
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from audit_core.mcp_http import Clients, Workspace, application
from audit_core.mcp_server import mcp
from audit_core.native_adapters import build_evm_foundry_receipt, build_laplace_bundle_receipt
from audit_core.reproduction_receipt import (
    TRUSTED_KEYS_SCHEMA,
    KeyRingStore,
    make_trusted_key_entry,
    sign_receipt,
)
from audit_core.reviewer_cards import (
    FINDING_DIGEST_SCHEMA,
    TRIAGED,
    VALIDATED,
    digest,
    make_card,
)

TOKEN = "v" * 40
AUTH_HEADERS = {"Authorization": f"Bearer {TOKEN}"}
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64

ACTIVE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x51" * 32)
RETIRED_KEY = Ed25519PrivateKey.from_private_bytes(b"\x52" * 32)
ROGUE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x53" * 32)


def _write_clients(path: Path, token: str = TOKEN) -> Path:
    path.write_text(
        json.dumps({hashlib.sha256(token.encode()).hexdigest(): {"client_id": "modulo"}}),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


def _write_trusted_keys(path: Path) -> Path:
    data = {
        "schema": TRUSTED_KEYS_SCHEMA,
        "keys": [
            make_trusted_key_entry(
                ACTIVE_KEY.public_key(),
                key_id="basanos-active-2026",
                status="active",
                not_before="2026-06-01T00:00:00Z",
            ),
            make_trusted_key_entry(
                RETIRED_KEY.public_key(),
                key_id="basanos-retired-2026q1",
                status="retired",
                not_before="2026-01-01T00:00:00Z",
                retired_valid_until="2026-06-30T23:59:59Z",
            ),
        ],
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _make_signed_evm_receipt(
    tmp_path: Path,
    *,
    key: Ed25519PrivateKey = ACTIVE_KEY,
    key_id: str = "basanos-active-2026",
    issued_at: str = "2026-12-24T12:00:00Z",
    signed_at: str = "2026-12-24T12:00:05Z",
    finding_id: str = "F-101",
) -> dict[str, Any]:
    poc = tmp_path / "PoC.t.sol"
    poc.write_text("contract PoC { function testExploit() public {} }\n", encoding="utf-8")
    unsigned = build_evm_foundry_receipt(
        receipt_id=f"rcpt-{finding_id}",
        finding_id=finding_id,
        engagement="vault",
        target_digest=DIGEST_A,
        poc_path=poc,
        cheatcode_lint_passed=True,
        counterfactual_passed=True,
        counterfactual_attack_elided_failed=True,
        fork_passed=True,
        fork_block_number=21_000_000,
        fork_chain_id=1,
        issued_at=issued_at,
    )
    return sign_receipt(unsigned, key, key_id=key_id, signed_at=signed_at)


def _praxis_request(
    files: dict[str, bytes],
    *,
    parameters: dict[str, Any] | None = None,
    process_id: str = "proc-1",
    attempt_id: str = "att-1",
    snapshot_id: str = "snap-1",
    check_id: str = "basanos-proof",
) -> dict[str, Any]:
    return {
        "schema": "praxis.validation-request",
        "schema_version": 1,
        "process_id": process_id,
        "attempt_id": attempt_id,
        "snapshot_id": snapshot_id,
        "check": {"check_id": check_id, "parameters": parameters or {}},
        "files": [
            {
                "path": path,
                "sha256": hashlib.sha256(content).hexdigest(),
                "content_base64": base64.b64encode(content).decode("ascii"),
            }
            for path, content in files.items()
        ],
    }


@pytest.fixture
def env_app(tmp_path: Path) -> tuple[TestClient, Path, Path]:
    ws_root = tmp_path / "ws"
    ws_root.mkdir()
    clients = Clients(_write_clients(tmp_path / "clients.json"))
    clients.load()
    keys_path = _write_trusted_keys(tmp_path / "trusted_keys.json")
    app = application(mcp, clients, Workspace(ws_root), trusted_keys=KeyRingStore(keys_path))
    return TestClient(app), ws_root, keys_path


class TestFindingDigestEndpoint:
    def test_requires_auth_and_read_only(self, env_app: tuple[TestClient, Path, Path]) -> None:
        client, _, _ = env_app
        assert client.get("/v1/findings/C1/digest").status_code == 401
        assert client.get("/v1/findings/C1/digest", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.post("/v1/findings/C1/digest", headers=AUTH_HEADERS).status_code == 405

    def test_returns_404_when_missing(self, env_app: tuple[TestClient, Path, Path]) -> None:
        client, _, _ = env_app
        resp = client.get("/v1/findings/C1/digest", headers=AUTH_HEADERS)
        assert resp.status_code == 404

    def test_returns_canonical_digest_and_tracks_upstream_drift(
        self, env_app: tuple[TestClient, Path, Path]
    ) -> None:
        client, ws_root, _ = env_app
        out_dir = ws_root / "targets" / "vault-audit-output"
        (out_dir / TRIAGED).parent.mkdir(parents=True)
        (out_dir / VALIDATED).parent.mkdir(parents=True)

        finding = {"id": "C1", "title": "Reentrancy drain", "severity": "high"}
        proof = {
            "id": "C1",
            "poc": {"verified": True, "gates": {"lint": "pass", "counterfactual": "pass", "fork": "pass"}},
        }
        (out_dir / TRIAGED).write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
        (out_dir / VALIDATED).write_text(json.dumps({"findings": [proof]}), encoding="utf-8")

        expected_sha = digest(finding, proof)
        resp = client.get("/v1/findings/C1/digest", headers=AUTH_HEADERS)
        assert resp.status_code == 200
        assert resp.json() == {
            "findingId": "C1",
            "artifactSha256": expected_sha,
            "schema": FINDING_DIGEST_SCHEMA,
        }

        # Also works when Modulo looks up by card id with ?engagement=vault
        card_id = make_card(finding, proof, engagement="vault")["id"]
        resp_card = client.get(f"/v1/findings/{card_id}/digest?engagement=vault", headers=AUTH_HEADERS)
        assert resp_card.status_code == 200
        assert resp_card.json()["artifactSha256"] == expected_sha

        # Drift simulation: mutating either triaged or validated changes the upstream digest!
        mutated = {**finding, "severity": "critical"}
        (out_dir / TRIAGED).write_text(json.dumps({"findings": [mutated]}), encoding="utf-8")
        drifted = client.get("/v1/findings/C1/digest", headers=AUTH_HEADERS)
        assert drifted.status_code == 200
        assert drifted.json()["artifactSha256"] == digest(mutated, proof)
        assert drifted.json()["artifactSha256"] != expected_sha

    def test_ambiguous_finding_id_across_engagements_fails_closed_409(
        self, env_app: tuple[TestClient, Path, Path]
    ) -> None:
        client, ws_root, _ = env_app
        for name, title in (("alpha", "Bug A"), ("beta", "Bug B")):
            out = ws_root / "targets" / f"{name}-audit-output"
            (out / TRIAGED).parent.mkdir(parents=True)
            (out / TRIAGED).write_text(
                json.dumps({"findings": [{"id": "C1", "title": title, "severity": "high"}]}),
                encoding="utf-8",
            )
        assert client.get("/v1/findings/C1/digest", headers=AUTH_HEADERS).status_code == 409
        ok_alpha = client.get("/v1/findings/C1/digest?engagement=alpha", headers=AUTH_HEADERS)
        assert ok_alpha.status_code == 200
        assert ok_alpha.json()["findingId"] == "C1"

    def test_rejects_traversal_engagement_query(
        self, env_app: tuple[TestClient, Path, Path]
    ) -> None:
        client, _, _ = env_app
        assert client.get("/v1/findings/C1/digest?engagement=../../etc", headers=AUTH_HEADERS).status_code == 400


class TestValidateEndpoint:
    def test_requires_auth(self, env_app: tuple[TestClient, Path, Path]) -> None:
        client, _, _ = env_app
        assert client.post("/v1/validate", json={}).status_code == 401
        assert client.post("/v1/validate", json={}, headers={"Authorization": "Bearer bad"}).status_code == 401

    def test_direct_receipt_pass_and_sabotage_fail_closed(
        self, env_app: tuple[TestClient, Path, Path], tmp_path: Path
    ) -> None:
        client, _, _ = env_app
        signed = _make_signed_evm_receipt(tmp_path)

        # Valid receipt passes
        ok = client.post("/v1/validate", json=signed, headers=AUTH_HEADERS)
        assert ok.status_code == 200
        body = ok.json()
        assert body["status"] == "pass" and body["valid"] is True and body["code"] == "ok"

        # Tampered payload fails closed
        tampered = copy.deepcopy(signed)
        tampered["findingId"] = "F-TAMPERED"
        bad = client.post("/v1/validate", json=tampered, headers=AUTH_HEADERS)
        assert bad.status_code == 200
        assert bad.json()["status"] == "fail" and bad.json()["valid"] is False
        assert bad.json()["code"] == "payload_digest_mismatch"

        # Unsigned receipt fails closed
        unsigned = {k: v for k, v in signed.items() if k != "signature"}
        uns = client.post("/v1/validate", json=unsigned, headers=AUTH_HEADERS)
        assert uns.status_code == 200
        assert uns.json()["status"] == "fail" and uns.json()["code"] == "unsigned_receipt"

        # Rogue key fails closed
        rogue = _make_signed_evm_receipt(tmp_path, key=ROGUE_KEY, key_id="rogue")
        r = client.post("/v1/validate", json=rogue, headers=AUTH_HEADERS)
        assert r.status_code == 200
        assert r.json()["status"] == "fail" and r.json()["code"] == "untrusted_key"

        # OIKOS-205 key rotation: pre-rotation retired key PASSES; post-retirement FAILS CLOSED
        pre_rot = _make_signed_evm_receipt(
            tmp_path,
            key=RETIRED_KEY,
            key_id="basanos-retired-2026q1",
            issued_at="2026-06-15T00:00:00Z",
            signed_at="2026-06-15T00:00:10Z",
        )
        ok_pre = client.post("/v1/validate", json=pre_rot, headers=AUTH_HEADERS)
        assert ok_pre.status_code == 200 and ok_pre.json()["status"] == "pass"

        post_rot = _make_signed_evm_receipt(
            tmp_path,
            key=RETIRED_KEY,
            key_id="basanos-retired-2026q1",
            issued_at="2026-07-05T00:00:00Z",
            signed_at="2026-07-05T00:00:10Z",
        )
        fail_post = client.post("/v1/validate", json=post_rot, headers=AUTH_HEADERS)
        assert fail_post.status_code == 200
        assert fail_post.json()["status"] == "fail" and fail_post.json()["code"] == "key_retired"

    def test_praxis_remote_validator_contract_exact_keys_and_verdicts(
        self, env_app: tuple[TestClient, Path, Path], tmp_path: Path
    ) -> None:
        """Exact wire compatibility with Praxis RemoteValidator (praxis.validation-result v1)."""
        client, _, _ = env_app
        signed = _make_signed_evm_receipt(tmp_path)
        raw = json.dumps(signed).encode("utf-8")

        req = _praxis_request(
            {"p6_exploit_development/reproduction-receipt.json": raw},
            parameters={
                "receipt": "p6_exploit_development/reproduction-receipt.json",
                "expected_finding_id": "F-101",
                "expected_substrate": "evm_foundry_poc",
            },
        )
        resp = client.post("/v1/validate", json=req, headers=AUTH_HEADERS)
        assert resp.status_code == 200
        ans = resp.json()
        expected_keys = {
            "schema",
            "schema_version",
            "process_id",
            "attempt_id",
            "snapshot_id",
            "check_id",
            "status",
            "reason",
            "stdout",
        }
        assert set(ans) == expected_keys
        assert ans["schema"] == "praxis.validation-result"
        assert ans["schema_version"] == 1
        assert (ans["process_id"], ans["attempt_id"], ans["snapshot_id"], ans["check_id"]) == (
            "proc-1",
            "att-1",
            "snap-1",
            "basanos-proof",
        )
        assert ans["status"] == "pass"

        # Tampered file sha256 inside Praxis envelope -> fail closed
        bad_digest_req = copy.deepcopy(req)
        bad_digest_req["files"][0]["sha256"] = DIGEST_B
        ans_bad = client.post("/v1/validate", json=bad_digest_req, headers=AUTH_HEADERS).json()
        assert ans_bad["status"] == "fail" and ans_bad["reason"] == "basanos.file.digest_mismatch"

        # Missing receipt file -> fail closed
        miss_req = _praxis_request({"README.md": b"hello"}, parameters={"receipt": "receipt.json"})
        ans_miss = client.post("/v1/validate", json=miss_req, headers=AUTH_HEADERS).json()
        assert ans_miss["status"] == "fail" and ans_miss["reason"] == "basanos.receipt.missing"

        # Wrong findingId binding -> fail closed
        wrong_bind = _praxis_request(
            {"receipt.json": raw},
            parameters={"receipt": "receipt.json", "expected_finding_id": "F-OTHER"},
        )
        ans_bind = client.post("/v1/validate", json=wrong_bind, headers=AUTH_HEADERS).json()
        assert ans_bind["status"] == "fail" and ans_bind["reason"] == "basanos.receipt.binding_mismatch"

        # Post-retirement retired key inside Praxis envelope -> fail closed
        retired_post = _make_signed_evm_receipt(
            tmp_path,
            key=RETIRED_KEY,
            key_id="basanos-retired-2026q1",
            issued_at="2026-07-02T00:00:00Z",
            signed_at="2026-07-02T00:00:05Z",
        )
        ret_req = _praxis_request({"receipt.json": json.dumps(retired_post).encode("utf-8")})
        ans_ret = client.post("/v1/validate", json=ret_req, headers=AUTH_HEADERS).json()
        assert ans_ret["status"] == "fail" and ans_ret["reason"] == "basanos.receipt.key_retired"

    def test_unconfigured_trusted_keys_fails_closed(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        clients = Clients(_write_clients(tmp_path / "clients.json"))
        clients.load()
        app = application(mcp, clients, Workspace(ws), trusted_keys=None)
        client = TestClient(app)

        signed = _make_signed_evm_receipt(tmp_path)
        res = client.post("/v1/validate", json=signed, headers=AUTH_HEADERS)
        assert res.status_code == 200
        assert res.json()["status"] == "fail"
        assert res.json()["code"] == "trusted_keys_unconfigured"

        praxis_res = client.post(
            "/v1/validate",
            json=_praxis_request({"r.json": json.dumps(signed).encode()}),
            headers=AUTH_HEADERS,
        )
        assert praxis_res.status_code == 200
        assert praxis_res.json()["status"] == "fail"
        assert praxis_res.json()["reason"] == "basanos.trusted_keys.unconfigured"

    def test_laplace_bundle_receipt_end_to_end_over_real_socket(self, tmp_path: Path) -> None:
        """Start the real audit-core-mcp --http subprocess with --trusted-keys and verify both endpoints."""
        ws = tmp_path / "ws"
        out = ws / "targets" / "kernel-audit-output"
        (out / TRIAGED).parent.mkdir(parents=True)
        finding = {"id": "N-42", "title": "Superblock race", "severity": "critical"}
        (out / TRIAGED).write_text(json.dumps({"findings": [finding]}), encoding="utf-8")

        clients_file = _write_clients(tmp_path / "clients.json")
        keys_file = _write_trusted_keys(tmp_path / "trusted_keys.json")

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])

        env = {k: v for k, v in os.environ.items() if not k.startswith("AUDIT_CORE_")}
        log_path = tmp_path / "server.log"
        with log_path.open("w") as log:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "audit_core.mcp_server",
                    "--http",
                    "--port",
                    str(port),
                    "--workspace",
                    str(ws),
                    "--clients",
                    str(clients_file),
                    "--trusted-keys",
                    str(keys_file),
                ],
                stderr=log,
                env=env,
            )
        try:
            for _ in range(200):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                        if r.status == 200:
                            break
                except OSError:
                    time.sleep(0.1)
            else:
                pytest.fail(log_path.read_text())

            # 1. GET /v1/findings/N-42/digest
            req_d = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/findings/N-42/digest",
                headers=AUTH_HEADERS,
            )
            with urllib.request.urlopen(req_d, timeout=10) as resp:
                assert resp.status == 200
                payload = json.loads(resp.read())
                assert payload == {
                    "findingId": "N-42",
                    "artifactSha256": digest(finding, None),
                    "schema": FINDING_DIGEST_SCHEMA,
                }

            # 2. POST /v1/validate with signed laplace_bundle receipt
            bundle = tmp_path / "boot.laplace"
            bundle.write_bytes(b"LAPLACE")
            seed_rcpt = tmp_path / "seed.json"
            seed_rcpt.write_text('{"schema":"laplace.fuzz-receipt-v1"}', encoding="utf-8")
            lap = build_laplace_bundle_receipt(
                receipt_id="rcpt-lap-42",
                finding_id="N-42",
                engagement="kernel",
                target_digest=DIGEST_A,
                bundle_path=bundle,
                accel="tcg",
                epochs=5,
                watch_last_write_address="0xffff800000100000",
                watch_last_write_rip="0xffffffff81001000",
                watch_last_write_symbol="commit_sb+0x10",
                watch_last_write_epoch=4,
                watch_last_write_step=1200,
                seed=7,
                seed_receipt_path=seed_rcpt,
                issued_at="2026-12-24T12:00:00Z",
            )
            signed_lap = sign_receipt(
                lap,
                ACTIVE_KEY,
                key_id="basanos-active-2026",
                signed_at="2026-12-24T12:00:05Z",
            )
            req_v = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/validate",
                data=json.dumps(signed_lap).encode("utf-8"),
                method="POST",
                headers={**AUTH_HEADERS, "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req_v, timeout=10) as resp:
                assert resp.status == 200
                verdict = json.loads(resp.read())
                assert verdict["status"] == "pass" and verdict["valid"] is True
                assert verdict["substrate"] == "laplace_bundle"
        finally:
            proc.terminate()
            assert proc.wait(30) == 0
