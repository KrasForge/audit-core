"""Tests for BASANOS-273 Hermetic Traffic & RPC Capture Proxy and cognitive lens."""

from __future__ import annotations

import hashlib
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

import audit_core.proxy  # noqa: F401
from audit_core.facts.parquet_io import read_parquet
from audit_core.proxy import (
    INTENT_ID_HEADER,
    PRINCIPAL_HEADER,
    TRAFFIC_PARQUET_COLUMNS,
    BasanosCaptureProxy,
    TrafficRecorder,
    UpstreamBlockedError,
    compute_body_structural_simhash,
    normalize_route,
    proxy_traffic_slice,
    simhash_hamming_distance,
    validate_upstream_target,
    verify_finding_exchange_bindings,
)

SPA_SOFT_404_HTML = (
    b"<!DOCTYPE html><html><head><title>App</title></head>"
    b'<body><div id="root"></div><script src="/bundle.js"></script></body></html>'
)


class _MockTargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        auth = self.headers.get("Authorization", "")
        path = self.path.split("?", 1)[0]

        if path.startswith("/api/v1/projects/"):
            # Vulnerable BOLA endpoint: returns project JSON to both tenant_a and tenant_b,
            # but denies anon with 401.
            if auth in ("Bearer tok_a", "Bearer tok_b"):
                payload = json.dumps(
                    {
                        "id": 42,
                        "owner": "tenant_a",
                        "secret_key": "proj_live_9911",
                        "members": [{"role": "owner", "uid": 7}],
                    }
                ).encode("utf-8")
                self._send_bytes(
                    200,
                    payload,
                    "application/json",
                    extra_headers={
                        "X-Internal-Service": "projects-api-v2",
                        "X-Envoy-Upstream-Service-Time": "4",
                        "X-CSRF-Token": "csrf_abc123xyz",
                    },
                )
            else:
                self._send_bytes(
                    401,
                    json.dumps({"error": "unauthorized"}).encode("utf-8"),
                    "application/json",
                )
            return

        if path == "/api/v1/admin/export":
            # Broken function-level auth: anon gets 200 with admin export JSON!
            payload = json.dumps({"export_id": "exp-1", "rows": 1200, "ok": True}).encode("utf-8")
            self._send_bytes(
                200,
                payload,
                "application/json",
                extra_headers={"X-Internal-Role": "superuser"},
            )
            return

        if path == "/api/v1/redirect-ssrf":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:8600/mcp")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/api/v1/redirect-local":
            self.send_response(302)
            self.send_header("Location", "/api/v1/health")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/api/v1/health":
            self._send_bytes(200, b'{"status":"ok"}', "application/json")
            return

        # SPA soft-404 fallback returning HTTP 200 HTML shell for unknown routes
        self._send_bytes(200, SPA_SOFT_404_HTML, "text/html; charset=utf-8")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b""
        if self.path == "/rpc":
            req = json.loads(raw.decode("utf-8"))
            resp = {"jsonrpc": "2.0", "id": req.get("id", 1), "result": "0x10"}
            self._send_bytes(200, json.dumps(resp).encode("utf-8"), "application/json")
            return
        self._send_bytes(404, b'{"error":"not_found"}', "application/json")


class _MockTargetServer:
    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _MockTargetHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _MockTargetServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)


def _proxy_request(
    proxy: BasanosCaptureProxy,
    method: str,
    target: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
    try:
        conn.request(method, target, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), resp_headers, resp_body
    finally:
        conn.close()


def test_normalize_route_placeholders() -> None:
    assert (
        normalize_route("/api/v1/projects/550e8400-e29b-41d4-a716-446655440000/export?z=1&a=2")
        == "/api/v1/projects/{id}/export"
    )
    assert normalize_route("/api/v2/users/987654/orders/12") == "/api/v2/users/{id}/orders/{id}"
    assert (
        normalize_route("/tx/0xdeadbeef1234567890abcdef1234567890abcdef/receipt")
        == "/tx/{id}/receipt"
    )
    assert normalize_route("/commits/a1b2c3d4e5f60718") == "/commits/{id}"
    assert normalize_route("/api/v1/health") == "/api/v1/health"
    assert normalize_route("/") == "/"


def test_structural_simhash_separates_json_from_soft_404_and_matches_same_schema() -> None:
    json_a = json.dumps({"id": 1, "owner": "alice", "items": [{"k": "v1"}]}).encode("utf-8")
    json_b = json.dumps(
        {"id": 999, "owner": "bob", "items": [{"k": "v2"}, {"k": "v3"}]}
    ).encode("utf-8")
    err_json = json.dumps({"error": "forbidden", "code": 403}).encode("utf-8")
    waf_decoy = b"Access Denied\nReference ID: 99887766\nContact security@example.test\n"

    h_a = compute_body_structural_simhash(json_a, "application/json")
    h_b = compute_body_structural_simhash(json_b, "application/json")
    h_err = compute_body_structural_simhash(err_json, "application/json")
    h_spa = compute_body_structural_simhash(SPA_SOFT_404_HTML, "text/html")
    h_waf = compute_body_structural_simhash(waf_decoy, "text/plain")

    assert len(h_a) == 16
    assert h_a == h_b, "identical JSON schemas with different values must hash identically"
    assert h_a != h_spa, "real 200 JSON must be distinct from SPA soft-404 HTML shell"
    assert h_a != h_err, "real 200 JSON must be distinct from error JSON skeleton"
    assert h_a != h_waf, "real 200 JSON must be distinct from WAF text decoy"
    assert simhash_hamming_distance(h_a, h_spa) > 0


def test_end_to_end_proxy_capture_parquet_artifacts_and_slices(tmp_path: Path) -> None:
    parquet_path = tmp_path / "audit-out" / "traffic.parquet"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"

    with (
        _MockTargetServer() as target,
        BasanosCaptureProxy(
            traffic_parquet_path=parquet_path,
            artifacts_dir=artifacts_dir,
            upstream_base_url=target.base_url,
            allow_loopback_upstream=True,
        ) as proxy,
    ):
        # 1. anon, tenant_a, tenant_b hit /api/v1/projects/<uuid>
        s_anon, h_anon, _ = _proxy_request(
            proxy,
            "GET",
            "/api/v1/projects/550e8400-e29b-41d4-a716-446655440000?z=1&a=2",
            headers={PRINCIPAL_HEADER: "anon", INTENT_ID_HEADER: "intent_01"},
        )
        assert s_anon == 401
        assert "x-basanos-exchange-id" in h_anon

        s_a, h_a, _ = _proxy_request(
            proxy,
            "GET",
            "/api/v1/projects/550e8400-e29b-41d4-a716-446655440000?b=2&a=1",
            headers={
                PRINCIPAL_HEADER: "tenant_a",
                INTENT_ID_HEADER: "intent_01",
                "Authorization": "Bearer tok_a",
            },
        )
        assert s_a == 200

        s_b, h_b, _ = _proxy_request(
            proxy,
            "GET",
            "/api/v1/projects/550e8400-e29b-41d4-a716-446655440000",
            headers={
                PRINCIPAL_HEADER: "tenant_b",
                INTENT_ID_HEADER: "intent_02",
                "Authorization": "Bearer tok_b",
            },
        )
        assert s_b == 200

        # 2. anon hits admin route (BFLA)
        s_adm, _, _ = _proxy_request(
            proxy,
            "GET",
            "/api/v1/admin/export",
            headers={PRINCIPAL_HEADER: "anon", INTENT_ID_HEADER: "intent_03"},
        )
        assert s_adm == 200

        # 3. Soft-404 HTML shell returning 200
        s_soft, _, _ = _proxy_request(
            proxy,
            "GET",
            "/zzz-nonexistent-calibration",
            headers={PRINCIPAL_HEADER: "anon", INTENT_ID_HEADER: "intent_04"},
        )
        assert s_soft == 200

        # 4. JSON-RPC POST exchange
        rpc_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber"}).encode()
        s_rpc, _, rpc_resp = _proxy_request(
            proxy,
            "POST",
            "/rpc",
            headers={
                PRINCIPAL_HEADER: "anon",
                INTENT_ID_HEADER: "intent_05",
                "Content-Type": "application/json",
            },
            body=rpc_body,
        )
        assert s_rpc == 200
        assert json.loads(rpc_resp)["result"] == "0x10"

        # 5. Cross-host redirect is blocked (302 -> http://127.0.0.1:8600/mcp)
        s_redir, h_redir, _ = _proxy_request(
            proxy,
            "GET",
            "/api/v1/redirect-ssrf",
            headers={PRINCIPAL_HEADER: "anon"},
        )
        assert s_redir == 403
        assert h_redir.get("x-basanos-proxy-error") == "REDIRECT_HOST_BLOCKED"

        # 6. Same-host relative redirect passes through without following
        s_local, h_local, _ = _proxy_request(
            proxy,
            "GET",
            "/api/v1/redirect-local",
            headers={PRINCIPAL_HEADER: "anon"},
        )
        assert s_local == 302
        assert h_local.get("location") == "/api/v1/health"

    # Verify traffic.parquet schema & round-trip
    cols, rows = read_parquet(parquet_path)
    assert tuple(cols) == TRAFFIC_PARQUET_COLUMNS
    assert len(rows) == 7

    # Verify raw request & response artifacts spilled & match SHA-256
    for row in rows:
        req_file = artifacts_dir / row["req_artifact_sha256"]
        resp_file = artifacts_dir / row["resp_artifact_sha256"]
        assert req_file.is_file()
        assert resp_file.is_file()
        assert hashlib.sha256(req_file.read_bytes()).hexdigest() == row["req_artifact_sha256"]
        assert hashlib.sha256(resp_file.read_bytes()).hexdigest() == row["resp_artifact_sha256"]
        assert row["response_latency_us"] >= 0
        assert row["timestamp_ns"] > 0

    # Verify query_keys_sorted and normalized_route
    by_exch = {r["exchange_id"]: r for r in rows}
    exch_a = by_exch[h_a["x-basanos-exchange-id"]]
    exch_b = by_exch[h_b["x-basanos-exchange-id"]]
    assert exch_a["normalized_route"] == "/api/v1/projects/{id}"
    assert exch_a["query_keys_sorted"] == "a,b"
    assert exch_a["body_structural_simhash"] == exch_b["body_structural_simhash"]

    soft_row = next(r for r in rows if r["normalized_route"] == "/zzz-nonexistent-calibration")
    assert soft_row["status_code"] == 200
    assert soft_row["body_structural_simhash"] != exch_a["body_structural_simhash"]

    # Verify proxy_traffic_slice: compare_principals
    cmp_slice = proxy_traffic_slice(
        parquet_path,
        mode="compare_principals",
        artifacts_dir=artifacts_dir,
    )
    assert len(json.dumps(cmp_slice, sort_keys=True).encode("utf-8")) <= 2048
    assert cmp_slice["truncated"] is False
    assert cmp_slice["anomalies_count"] >= 2
    anomalies_by_route = {r["route"]: r["anomalies"] for r in cmp_slice["routes"]}
    assert "BOLA_CROSS_TENANT_SAME_SIMHASH" in anomalies_by_route["/api/v1/projects/{id}"]
    assert "BFLA_ANON_2XX_ON_PRIVILEGED_ROUTE" in anomalies_by_route["/api/v1/admin/export"]

    # Verify proxy_traffic_slice: search_headers_or_tokens (internal headers + CSRF query)
    hdr_slice = proxy_traffic_slice(
        parquet_path,
        mode="search_headers_or_tokens",
        artifacts_dir=artifacts_dir,
        query="X-Internal-*",
    )
    assert len(json.dumps(hdr_slice, sort_keys=True).encode("utf-8")) <= 2048
    assert hdr_slice["total_matches"] >= 2

    csrf_slice = proxy_traffic_slice(
        parquet_path,
        mode="search_headers_or_tokens",
        artifacts_dir=artifacts_dir,
        query="csrf_abc123xyz",
    )
    assert len(json.dumps(csrf_slice, sort_keys=True).encode("utf-8")) <= 2048
    assert csrf_slice["total_matches"] == 2


def test_proxy_traffic_slice_enforces_2048_byte_cap_and_spills(tmp_path: Path) -> None:
    parquet_path = tmp_path / "traffic.parquet"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    recorder = TrafficRecorder(parquet_path, artifacts_dir)

    body_json = json.dumps({"ok": True, "item": "data"}).encode("utf-8")
    for idx in range(120):
        route = f"/api/v1/resource-category-{idx:03d}/item"
        raw_req = f"GET {route} HTTP/1.1\r\nHost: 198.18.0.10\r\n\r\n".encode()
        raw_resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"X-Internal-Node: worker-01\r\n\r\n"
            + body_json
        )
        recorder.record_exchange(
            method="GET",
            path=route,
            auth_principal_tag="tenant_a",
            status_code=200,
            response_latency_us=120,
            raw_request=raw_req,
            raw_response=raw_resp,
            response_body=body_json,
            response_content_type="application/json",
            intent_id="intent_bulk",
            flush=False,
        )
    recorder.flush()

    cmp_res = proxy_traffic_slice(
        parquet_path,
        mode="compare_principals",
        artifacts_dir=artifacts_dir,
        max_bytes=2048,
    )
    encoded_cmp = json.dumps(cmp_res, sort_keys=True).encode("utf-8")
    assert len(encoded_cmp) <= 2048
    assert cmp_res["truncated"] is True
    assert cmp_res["spill_artifact_sha256"] is not None
    spill_file = artifacts_dir / cmp_res["spill_artifact_sha256"]
    assert spill_file.is_file()
    full_payload = json.loads(spill_file.read_text(encoding="utf-8"))
    assert len(full_payload["routes"]) == 120

    search_res = proxy_traffic_slice(
        parquet_path,
        mode="search_headers_or_tokens",
        artifacts_dir=artifacts_dir,
        query="X-Internal-*",
        max_bytes=2048,
    )
    encoded_search = json.dumps(search_res, sort_keys=True).encode("utf-8")
    assert len(encoded_search) <= 2048
    assert search_res["truncated"] is True
    assert search_res["spill_artifact_sha256"] is not None
    assert (artifacts_dir / search_res["spill_artifact_sha256"]).is_file()


def test_ssrf_blocks_disallowed_upstream_ips(tmp_path: Path) -> None:
    # Unit validation of pre-connect CIDR allowlist
    assert validate_upstream_target("198.18.0.42", 8080) == "198.18.0.42"
    with pytest.raises(UpstreamBlockedError):
        validate_upstream_target("127.0.0.1", 8600)
    with pytest.raises(UpstreamBlockedError):
        validate_upstream_target("10.99.0.1", 5432)
    with pytest.raises(UpstreamBlockedError):
        validate_upstream_target("169.254.169.254", 80)

    # End-to-end proxy rejects loopback upstream when allow_loopback_upstream=False
    parquet_path = tmp_path / "traffic.parquet"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"

    with (
        _MockTargetServer() as target,
        BasanosCaptureProxy(
            traffic_parquet_path=parquet_path,
            artifacts_dir=artifacts_dir,
            upstream_base_url=target.base_url,
            allowed_cidrs=("198.18.0.0/24",),
            allow_loopback_upstream=False,
        ) as proxy,
    ):
        status, headers, body = _proxy_request(proxy, "GET", "/api/v1/health")
        assert status == 403
        assert headers.get("x-basanos-proxy-error") == "UPSTREAM_IP_BLOCKED"
        assert json.loads(body)["error"] == "UPSTREAM_IP_BLOCKED"

        # Forward-proxy SSRF to cloud metadata IP is also blocked
        status2, headers2, _ = _proxy_request(
            proxy,
            "GET",
            "http://169.254.169.254/latest/meta-data/",
        )
        assert status2 == 403
        assert headers2.get("x-basanos-proxy-error") == "UPSTREAM_IP_BLOCKED"

    # Binding proxy itself to non-loopback address is forbidden
    with pytest.raises(ValueError, match="loopback"):
        BasanosCaptureProxy(
            traffic_parquet_path=parquet_path,
            artifacts_dir=artifacts_dir,
            bind_host="0.0.0.0",
        )


def test_verify_finding_exchange_bindings_pass_and_fail(tmp_path: Path) -> None:
    parquet_path = tmp_path / "traffic.parquet"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    recorder = TrafficRecorder(parquet_path, artifacts_dir)

    body = b'{"secret":"leaked"}'
    row = recorder.record_exchange(
        method="GET",
        path="/api/v1/projects/99",
        auth_principal_tag="tenant_b",
        status_code=200,
        response_latency_us=250,
        raw_request=b"GET /api/v1/projects/99 HTTP/1.1\r\nHost: 198.18.0.5\r\n\r\n",
        raw_response=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body,
        response_body=body,
        response_content_type="application/json",
        intent_id="intent_p6",
    )

    valid_findings: list[dict[str, Any]] = [
        {
            "finding_id": "F-001",
            "substrate": "app_service",
            "exchange_id": row["exchange_id"],
            "resp_artifact_sha256": row["resp_artifact_sha256"],
        },
        {
            "finding_id": "F-002",
            "substrate": "evm_protocol",
            # Non-app_service finding does not require proxy exchange binding
        },
    ]
    report_ok = verify_finding_exchange_bindings(
        valid_findings,
        parquet_path,
        artifacts_dir=artifacts_dir,
    )
    assert report_ok.ok is True
    assert report_ok.checked_count == 1
    assert report_ok.skipped_non_app_service == 1
    assert report_ok.issues == ()

    bad_findings: list[dict[str, Any]] = [
        {
            "finding_id": "F-MISSING-EXCH",
            "substrate": "app_service",
            "resp_artifact_sha256": row["resp_artifact_sha256"],
        },
        {
            "finding_id": "F-UNKNOWN-EXCH",
            "substrate": "app_service",
            "exchange_id": "exch_nonexistent",
            "resp_artifact_sha256": row["resp_artifact_sha256"],
        },
        {
            "finding_id": "F-BAD-SHA",
            "substrate": "app_service",
            "exchange_id": row["exchange_id"],
            "resp_artifact_sha256": "0" * 64,
        },
        {
            "finding_id": "F-MISSING-SHA",
            "substrate": "app_service",
            "exchange_id": row["exchange_id"],
        },
    ]
    report_fail = verify_finding_exchange_bindings(bad_findings, parquet_path)
    assert report_fail.ok is False
    assert report_fail.checked_count == 4
    reasons = {issue.finding_id: issue.reason for issue in report_fail.issues}
    assert reasons == {
        "F-MISSING-EXCH": "MISSING_EXCHANGE_ID",
        "F-UNKNOWN-EXCH": "UNKNOWN_EXCHANGE_ID",
        "F-BAD-SHA": "RESP_ARTIFACT_SHA256_MISMATCH",
        "F-MISSING-SHA": "MISSING_RESP_ARTIFACT_SHA256",
    }

    missing_parquet_report = verify_finding_exchange_bindings(
        valid_findings,
        tmp_path / "does-not-exist.parquet",
    )
    assert missing_parquet_report.ok is False
    assert missing_parquet_report.issues[0].reason == "TRAFFIC_PARQUET_MISSING"


def test_forward_proxy_mode_and_soft_404_not_flagged_as_bola(tmp_path: Path) -> None:
    parquet_path = tmp_path / "forward.parquet"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"

    with (
        _MockTargetServer() as target,
        BasanosCaptureProxy(
            traffic_parquet_path=parquet_path,
            artifacts_dir=artifacts_dir,
            upstream_base_url=None,
            allow_loopback_upstream=True,
        ) as proxy,
    ):
        status, _, body = _proxy_request(
            proxy,
            "GET",
            f"{target.base_url}/api/v1/health",
            headers={PRINCIPAL_HEADER: "tenant_a", INTENT_ID_HEADER: "intent_fwd"},
        )
        assert status == 200
        assert json.loads(body) == {"status": "ok"}

    # Verify tenant_b receiving a 200 SPA soft-404 HTML shell does not trigger BOLA
    recorder = TrafficRecorder(parquet_path, artifacts_dir)
    real_json = b'{"invoice_id": 77, "amount": 500}'
    recorder.record_exchange(
        method="GET",
        path="/api/v1/invoices/77",
        auth_principal_tag="tenant_a",
        status_code=200,
        response_latency_us=100,
        raw_request=b"GET /api/v1/invoices/77 HTTP/1.1\r\nHost: 198.18.0.5\r\n\r\n",
        raw_response=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + real_json,
        response_body=real_json,
        response_content_type="application/json",
    )
    recorder.record_exchange(
        method="GET",
        path="/api/v1/invoices/77",
        auth_principal_tag="tenant_b",
        status_code=200,
        response_latency_us=95,
        raw_request=b"GET /api/v1/invoices/77 HTTP/1.1\r\nHost: 198.18.0.5\r\n\r\n",
        raw_response=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + SPA_SOFT_404_HTML,
        response_body=SPA_SOFT_404_HTML,
        response_content_type="text/html",
    )

    diff = proxy_traffic_slice(
        parquet_path,
        mode="compare_principals",
        artifacts_dir=artifacts_dir,
        route_filter="/api/v1/invoices/",
    )
    assert diff["anomalies_count"] == 0
    assert diff["routes"][0]["anomalies"] == []
