"""Hermetic Traffic & RPC Capture Proxy (``basanos-capture-proxy``) and sub-2 KiB cognitive lens.

Implements Section 7 (``BASANOS-273``) of the Basanos Counter-ARTEX Hardening &
Next-Gen Exploration Architecture specification:

* Pure-stdlib loopback HTTP/1.1 & JSON-RPC reverse/forward recording proxy
  with pre-connect IP CIDR allowlisting (anti-SSRF / anti-DNS-rebinding) and
  cross-host redirect blocking.
* Apache Parquet v1 traffic index (``traffic.parquet``) written via
  :mod:`audit_core.facts.parquet_io` and content-addressed raw payload spills
  under ``.praxis/artifacts/<sha256>``.
* Deterministic 64-bit structural body SimHash separating real JSON responses
  from SPA soft-404 HTML shells and WAF decoys.
* Sub-2 KiB ``proxy_traffic_slice`` cognitive lens (``compare_principals`` and
  ``search_headers_or_tokens``) with guaranteed PrefixGuard spill-on-overflow.
* Mandatory ``p6`` verbatim finding-to-exchange binding verification.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.parse
import uuid
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Literal

import audit_core.agent_tools as _agent_tools  # noqa: F401
from audit_core.facts.parquet_io import ColumnSpec, read_parquet, write_parquet

PRINCIPAL_HEADER = "X-Basanos-Principal"
INTENT_ID_HEADER = "X-Basanos-Intent-Id"
EXCHANGE_ID_HEADER = "X-Basanos-Exchange-Id"
PROXY_ERROR_HEADER = "X-Basanos-Proxy-Error"

VALID_PRINCIPALS: tuple[str, ...] = ("anon", "tenant_a", "tenant_b", "admin")

#: Canonical Section 7.1 ``traffic.parquet`` schema.
TRAFFIC_PARQUET_COLUMNS: tuple[ColumnSpec, ...] = (
    ColumnSpec("exchange_id", "string"),
    ColumnSpec("intent_id", "string"),
    ColumnSpec("timestamp_ns", "int64"),
    ColumnSpec("method", "string"),
    ColumnSpec("normalized_route", "string"),
    ColumnSpec("query_keys_sorted", "string"),
    ColumnSpec("auth_principal_tag", "string"),
    ColumnSpec("status_code", "int32"),
    ColumnSpec("response_latency_us", "int64"),
    ColumnSpec("body_structural_simhash", "string"),
    ColumnSpec("req_artifact_sha256", "string"),
    ColumnSpec("resp_artifact_sha256", "string"),
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_INTERNAL_STRIP_HEADERS = frozenset(
    {
        PRINCIPAL_HEADER.lower(),
        INTENT_ID_HEADER.lower(),
    }
)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_ID_RE = re.compile(r"^\d+$")
_HEX_HASH_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]{6,}|(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,}|[0-9a-fA-F]{16,})$"
)

_HTML_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_HTML_LANDMARK_ATTRS = frozenset({"id", "role", "type", "name", "rel"})

_PRIVILEGED_ROUTE_TOKENS = (
    "admin",
    "internal",
    "debug",
    "actuator",
    "staff",
    "manage",
    "system",
    "export",
)

_DEFAULT_INTERESTING_HEADER_PREFIXES = (
    "x-internal-",
    "x-envoy-",
    "x-debug-",
    "x-forwarded-",
    "x-csrf-",
    "x-xsrf-",
)
_DEFAULT_INTERESTING_HEADERS = frozenset(
    {
        "x-real-ip",
        "x-powered-by",
        "x-request-id",
        "set-cookie",
        "www-authenticate",
    }
)
_DEFAULT_BODY_TOKEN_RE = re.compile(
    r"(?:csrf[_-]?token|xsrf[_-]?token|x-internal-[a-z0-9_-]+|x-envoy-[a-z0-9_-]+)",
    re.IGNORECASE,
)


class UpstreamBlockedError(PermissionError):
    """Raised when an upstream IP or cross-host redirect violates proxy allowlists."""

    def __init__(self, reason: str, code: str = "UPSTREAM_IP_BLOCKED") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


# ── Route Normalization ──────────────────────────────────────────────────────


def normalize_route(path: str) -> str:
    """Replace UUIDs, hex hashes, and numeric IDs in *path* with ``{id}``."""
    raw_path = path.split("?", 1)[0].split("#", 1)[0]
    if not raw_path:
        return "/"
    segments = [seg for seg in raw_path.split("/") if seg]
    if not segments:
        return "/"
    normalized: list[str] = []
    for seg in segments:
        if _UUID_RE.match(seg) or _NUMERIC_ID_RE.match(seg) or _HEX_HASH_RE.match(seg):
            normalized.append("{id}")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


# ── Structural Body SimHash ──────────────────────────────────────────────────


def _simhash64(weighted_features: Sequence[tuple[str, int]]) -> str:
    """Compute a deterministic 64-bit SimHash as 16 lowercase hex chars."""
    if not weighted_features:
        return "0" * 16
    acc = [0] * 64
    for feature, weight in weighted_features:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        h = int.from_bytes(digest, "big")
        for bit in range(64):
            if (h >> bit) & 1:
                acc[bit] += weight
            else:
                acc[bit] -= weight
    result = 0
    for bit, total in enumerate(acc):
        if total > 0:
            result |= 1 << bit
    return f"{result:016x}"


def simhash_hamming_distance(a: str, b: str) -> int:
    """Return bit-level Hamming distance between two 64-bit hex SimHashes."""
    return (int(a, 16) ^ int(b, 16)).bit_count()


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _extract_json_features(obj: Any, path: str, out: set[str]) -> None:
    tname = _json_type_name(obj)
    out.add(f"json:{path}:{tname}")
    if isinstance(obj, dict):
        for key in sorted(obj.keys(), key=str):
            child_path = f"{path}.{key}"
            _extract_json_features(obj[key], child_path, out)
    elif isinstance(obj, list):
        bucket = "empty" if not obj else "nonempty"
        out.add(f"json:{path}[]:{bucket}")
        # Deduplicate structural element shapes so arrays of identical schema hash identically.
        for item in obj:
            _extract_json_features(item, f"{path}[]", out)


class _HTMLSkeletonParser(HTMLParser):
    """Collect tag-nesting paths and structural landmark attributes without volatile text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._stack: list[str] = []
        self.features: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self._stack.append(tag_l)
        nest = ">".join(self._stack)
        self.features.add(f"html:tag:{nest}")
        attr_names = sorted({k.lower() for k, _ in attrs if k})
        if attr_names:
            self.features.add(f"html:attrs:{nest}:{','.join(attr_names)}")
        for k, v in attrs:
            kl = k.lower()
            if kl in _HTML_LANDMARK_ATTRS and v:
                val_norm = v.strip()[:40]
                self.features.add(f"html:landmark:{nest}:{kl}={val_norm}")
        if tag_l in _HTML_VOID_TAGS:
            self._stack.pop()

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self._stack.append(tag_l)
        nest = ">".join(self._stack)
        self.features.add(f"html:tag:{nest}")
        self._stack.pop()

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx] == tag_l:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if data.strip() and self._stack:
            self.features.add(f"html:has_text:{'>'.join(self._stack)}")


def _extract_text_features(text: str) -> list[tuple[str, int]]:
    lines = text.splitlines()
    n = len(lines)
    if n == 0:
        line_bucket = "0"
    elif n == 1:
        line_bucket = "1"
    elif n <= 5:
        line_bucket = "2-5"
    elif n <= 20:
        line_bucket = "6-20"
    else:
        line_bucket = "21+"
    features: list[tuple[str, int]] = [
        ("fmt:text", 6),
        (f"text:lines:{line_bucket}", 3),
    ]
    seen: set[str] = set()
    for idx, raw_line in enumerate(lines[:64]):
        line = raw_line.strip()
        if not line:
            sig = "blank"
        elif ":" in line and not line.startswith("http"):
            key = line.split(":", 1)[0].strip().lower()[:32]
            sig = f"kv:{key}"
        elif "=" in line and " " not in line.split("=", 1)[0]:
            key = line.split("=", 1)[0].strip().lower()[:32]
            sig = f"eq:{key}"
        else:
            toks = line.split()
            tok_shapes: list[str] = []
            for tok in toks[:8]:
                if _UUID_RE.match(tok):
                    tok_shapes.append("uuid")
                elif _NUMERIC_ID_RE.match(tok):
                    tok_shapes.append("num")
                elif _HEX_HASH_RE.match(tok):
                    tok_shapes.append("hex")
                elif tok.isalpha():
                    tok_shapes.append("word")
                else:
                    tok_shapes.append("mix")
            sig = f"toks:{len(toks)}:{'_'.join(tok_shapes)}"
        feat = f"text:shape:{idx if idx < 4 else 'body'}:{sig}"
        if feat not in seen:
            seen.add(feat)
            features.append((feat, 2))
    return features


def compute_body_structural_simhash(body: bytes, content_type: str = "") -> str:
    """Compute a deterministic 64-bit hex structural SimHash of an HTTP response body.

    Separates structured JSON payloads (sorted key-path + value-type skeleton)
    from HTML documents (tag-nesting + landmark skeleton, e.g. SPA soft-404
    shells) and plain-text / WAF decoy bodies.
    """
    if not body or not body.strip():
        return _simhash64([("fmt:empty", 8)])

    ct = content_type.lower()
    stripped = body.lstrip()

    # 1. JSON structural skeleton
    looks_json = "json" in ct or stripped[:1] in (b"{", b"[")
    if looks_json:
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        if parsed is not None or (stripped == b"null" and "json" in ct):
            json_feats: set[str] = set()
            _extract_json_features(parsed, "$", json_feats)
            weighted: list[tuple[str, int]] = [
                ("fmt:json", 8),
                (f"json:root:{_json_type_name(parsed)}", 4),
            ]
            for feat in sorted(json_feats):
                weighted.append((feat, 2))
            return _simhash64(weighted)

    # 2. HTML structural skeleton
    prefix_l = stripped[:64].lower()
    looks_html = (
        "html" in ct
        or "xhtml" in ct
        or prefix_l.startswith(b"<!doctype html")
        or prefix_l.startswith(b"<html")
        or (prefix_l.startswith(b"<") and b">" in stripped[:256])
    )
    if looks_html:
        text = body.decode("utf-8", errors="replace")
        parser = _HTMLSkeletonParser()
        try:
            parser.feed(text)
            parser.close()
        except Exception:
            pass
        if parser.features:
            weighted_html: list[tuple[str, int]] = [("fmt:html", 8)]
            for feat in sorted(parser.features):
                weighted_html.append((feat, 2))
            return _simhash64(weighted_html)

    # 3. Plain text / fallback token skeleton
    text = body.decode("utf-8", errors="replace")
    return _simhash64(_extract_text_features(text))


# ── Pre-Connect IP Validation ────────────────────────────────────────────────


def validate_upstream_target(
    host: str,
    port: int,
    *,
    allowed_cidrs: Sequence[str] = ("198.18.0.0/24",),
    allow_loopback_upstream: bool = False,
) -> str:
    """Resolve *host* once and validate all IPs against *allowed_cidrs*.

    Returns the pinned IP string to connect to, or raises :class:`UpstreamBlockedError`
    if any resolved address falls outside the permitted CIDR set.
    """
    clean_host = host.strip()
    if clean_host.startswith("[") and clean_host.endswith("]"):
        clean_host = clean_host[1:-1]
    if not clean_host:
        raise UpstreamBlockedError("empty upstream host", code="UPSTREAM_IP_BLOCKED")

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        ipaddress.ip_network(cidr, strict=False) for cidr in allowed_cidrs
    ]
    if allow_loopback_upstream:
        networks.append(ipaddress.ip_network("127.0.0.0/8"))
        networks.append(ipaddress.ip_network("::1/128"))

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        resolved_ips.append(ipaddress.ip_address(clean_host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UpstreamBlockedError(
                f"DNS resolution failed for upstream host {clean_host!r}: {exc}",
                code="UPSTREAM_DNS_FAILED",
            ) from exc
        for info in infos:
            sockaddr = info[4]
            ip_str = str(sockaddr[0])
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj not in resolved_ips:
                resolved_ips.append(ip_obj)

    if not resolved_ips:
        raise UpstreamBlockedError(
            f"no IP addresses resolved for upstream host {clean_host!r}",
            code="UPSTREAM_DNS_FAILED",
        )

    for ip_obj in resolved_ips:
        if not any(ip_obj in net for net in networks):
            raise UpstreamBlockedError(
                f"upstream IP {ip_obj} (host={clean_host!r}) outside allowed CIDRs",
                code="UPSTREAM_IP_BLOCKED",
            )

    return str(resolved_ips[0])


# ── Traffic Recorder ─────────────────────────────────────────────────────────


def _spill_bytes(artifacts_dir: Path, data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    target = artifacts_dir / digest
    if not target.exists():
        tmp = artifacts_dir / f".{digest}.{os.getpid()}.{threading.get_ident()}.tmp"
        tmp.write_bytes(data)
        os.replace(tmp, target)
    return digest


class TrafficRecorder:
    """Thread-safe recorder spilling raw HTTP artifacts and indexing ``traffic.parquet``."""

    def __init__(self, traffic_parquet_path: Path, artifacts_dir: Path) -> None:
        self.traffic_parquet_path = Path(traffic_parquet_path)
        self.artifacts_dir = Path(artifacts_dir)
        self._lock = threading.Lock()
        self._rows: list[dict[str, Any]] = []
        if self.traffic_parquet_path.exists():
            _, existing = read_parquet(self.traffic_parquet_path)
            self._rows = list(existing)

    def spill_artifact(self, data: bytes) -> str:
        """Content-address *data* under ``artifacts_dir/<sha256>`` and return hex digest."""
        return _spill_bytes(self.artifacts_dir, data)

    def record_exchange(
        self,
        *,
        method: str,
        path: str,
        auth_principal_tag: str,
        status_code: int,
        response_latency_us: int,
        raw_request: bytes,
        raw_response: bytes,
        response_body: bytes,
        response_content_type: str = "",
        intent_id: str = "",
        exchange_id: str | None = None,
        timestamp_ns: int | None = None,
        flush: bool = True,
    ) -> dict[str, Any]:
        """Record one HTTP/RPC exchange, spill raw payloads, and optionally flush Parquet."""
        split = urllib.parse.urlsplit(path)
        query_params = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        query_keys_sorted = ",".join(sorted(query_params.keys()))
        norm_route = normalize_route(split.path)
        simhash = compute_body_structural_simhash(response_body, response_content_type)
        req_sha = self.spill_artifact(raw_request)
        resp_sha = self.spill_artifact(raw_response)

        principal = (auth_principal_tag or "anon").strip().lower() or "anon"
        row: dict[str, Any] = {
            "exchange_id": exchange_id or f"exch_{uuid.uuid4().hex[:16]}",
            "intent_id": intent_id,
            "timestamp_ns": int(timestamp_ns if timestamp_ns is not None else time.time_ns()),
            "method": method.upper(),
            "normalized_route": norm_route,
            "query_keys_sorted": query_keys_sorted,
            "auth_principal_tag": principal,
            "status_code": int(status_code),
            "response_latency_us": int(max(0, response_latency_us)),
            "body_structural_simhash": simhash,
            "req_artifact_sha256": req_sha,
            "resp_artifact_sha256": resp_sha,
        }

        with self._lock:
            self._rows.append(row)
            if flush:
                self._flush_unlocked()
        return dict(row)

    def _flush_unlocked(self) -> Path:
        self.traffic_parquet_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.traffic_parquet_path.parent / (
            f".{self.traffic_parquet_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        write_parquet(
            tmp,
            TRAFFIC_PARQUET_COLUMNS,
            self._rows,
            created_by="basanos-capture-proxy-v1",
        )
        os.replace(tmp, self.traffic_parquet_path)
        return self.traffic_parquet_path

    def flush(self) -> Path:
        """Persist all recorded exchanges atomically to ``traffic.parquet``."""
        with self._lock:
            return self._flush_unlocked()

    def read_rows(self) -> list[dict[str, Any]]:
        """Read recorded rows back from ``traffic.parquet``."""
        if not self.traffic_parquet_path.exists():
            return []
        _, rows = read_parquet(self.traffic_parquet_path)
        return rows


# ── Hermetic Capture Proxy ───────────────────────────────────────────────────


def _format_raw_http_request(
    method: str,
    target_path: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
) -> bytes:
    lines = [f"{method} {target_path} HTTP/1.1"]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", errors="replace")
    return head + body


def _format_raw_http_response(
    status_code: int,
    reason: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
) -> bytes:
    lines = [f"HTTP/1.1 {status_code} {reason}"]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", errors="replace")
    return head + body


class _CaptureHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    proxy_owner: BasanosCaptureProxy


class BasanosCaptureProxy:
    """Hermetic loopback HTTP/1.1 & JSON-RPC recording reverse/forward proxy.

    * Binds strictly to loopback (default ``127.0.0.1:0`` ephemeral port).
    * Validates resolved upstream IPs against ``allowed_cidrs`` (default
      ``("198.18.0.0/24",)``; set ``allow_loopback_upstream=True`` only for
      hermetic local unit tests).
    * Blocks cross-host ``3xx`` redirects (``REDIRECT_HOST_BLOCKED``).
    * Records every exchange to ``traffic.parquet`` and spills raw request &
      response wire bytes to ``artifacts_dir/<sha256>``.
    """

    def __init__(
        self,
        *,
        traffic_parquet_path: Path,
        artifacts_dir: Path,
        upstream_base_url: str | None = None,
        allowed_cidrs: Sequence[str] = ("198.18.0.0/24",),
        allow_loopback_upstream: bool = False,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        upstream_timeout_sec: float = 10.0,
    ) -> None:
        try:
            bind_ip = ipaddress.ip_address(bind_host)
        except ValueError as exc:
            raise ValueError(f"bind_host must be a loopback IP literal, got {bind_host!r}") from exc
        if not bind_ip.is_loopback:
            raise ValueError(
                f"BasanosCaptureProxy must bind strictly to loopback, got {bind_host!r}"
            )

        self.bind_host = bind_host
        self.bind_port = bind_port
        self.upstream_base_url = upstream_base_url.rstrip("/") if upstream_base_url else None
        self.allowed_cidrs = tuple(allowed_cidrs)
        self.allow_loopback_upstream = allow_loopback_upstream
        self.upstream_timeout_sec = upstream_timeout_sec
        self.recorder = TrafficRecorder(
            traffic_parquet_path=Path(traffic_parquet_path),
            artifacts_dir=Path(artifacts_dir),
        )
        self._server: _CaptureHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        if self._server is None:
            return self.bind_host
        return str(self._server.server_address[0])

    @property
    def port(self) -> int:
        if self._server is None:
            return self.bind_port
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> BasanosCaptureProxy:
        """Start the loopback proxy server in a background daemon thread."""
        if self._server is not None:
            return self
        server = _CaptureHTTPServer((self.bind_host, self.bind_port), _ProxyRequestHandler)
        server.proxy_owner = self
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="basanos-capture-proxy",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop the proxy server and flush ``traffic.parquet``."""
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5.0)
        self.recorder.flush()

    def __enter__(self) -> BasanosCaptureProxy:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()

    def resolve_request_target(self, request_path: str) -> tuple[str, str, int, str]:
        """Resolve (scheme, host, port, path_and_query) for forward or reverse mode."""
        parsed = urllib.parse.urlsplit(request_path)
        if parsed.scheme and parsed.netloc:
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                raise UpstreamBlockedError(
                    f"unsupported upstream scheme: {scheme!r}",
                    code="UPSTREAM_SCHEME_BLOCKED",
                )
            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
            path_q = parsed.path or "/"
            if parsed.query:
                path_q = f"{path_q}?{parsed.query}"
            return scheme, host, port, path_q

        if not self.upstream_base_url:
            raise UpstreamBlockedError(
                "relative proxy request without configured upstream_base_url",
                code="NO_UPSTREAM_CONFIGURED",
            )
        base = urllib.parse.urlsplit(self.upstream_base_url)
        scheme = base.scheme.lower()
        if scheme not in ("http", "https"):
            raise UpstreamBlockedError(
                f"unsupported upstream scheme: {scheme!r}",
                code="UPSTREAM_SCHEME_BLOCKED",
            )
        host = base.hostname or ""
        port = base.port or (443 if scheme == "https" else 80)
        base_path = base.path.rstrip("/")
        rel = request_path if request_path.startswith("/") else f"/{request_path}"
        path_q = f"{base_path}{rel}" if base_path else rel
        return scheme, host, port, path_q

    def check_redirect_allowed(
        self,
        *,
        status_code: int,
        headers: Sequence[tuple[str, str]],
        origin_scheme: str,
        origin_host: str,
        origin_port: int,
        origin_path: str,
    ) -> None:
        """Block any 3xx cross-host (or non-HTTP) redirect."""
        if status_code not in _REDIRECT_STATUSES:
            return
        location = ""
        for k, v in headers:
            if k.lower() == "location":
                location = v.strip()
                break
        if not location:
            return
        origin_url = f"{origin_scheme}://{origin_host}:{origin_port}{origin_path}"
        resolved = urllib.parse.urlsplit(urllib.parse.urljoin(origin_url, location))
        loc_scheme = resolved.scheme.lower()
        loc_host = (resolved.hostname or "").lower()
        loc_port = resolved.port or (443 if loc_scheme == "https" else 80)
        if (
            loc_scheme != origin_scheme.lower()
            or loc_host != origin_host.lower()
            or loc_port != origin_port
        ):
            raise UpstreamBlockedError(
                f"cross-host redirect blocked: {location!r}",
                code="REDIRECT_HOST_BLOCKED",
            )


class _ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _handle_all(self) -> None:
        server = self.server
        assert isinstance(server, _CaptureHTTPServer)
        proxy = server.proxy_owner

        content_length = int(self.headers.get("Content-Length") or "0")
        req_body = self.rfile.read(content_length) if content_length > 0 else b""

        principal = (self.headers.get(PRINCIPAL_HEADER) or "anon").strip().lower() or "anon"
        intent_id = (self.headers.get(INTENT_ID_HEADER) or "").strip()

        raw_in_headers = list(self.headers.items())
        start_ns = time.perf_counter_ns()

        try:
            scheme, host, port, target_path = proxy.resolve_request_target(self.path)
            pinned_ip = validate_upstream_target(
                host,
                port,
                allowed_cidrs=proxy.allowed_cidrs,
                allow_loopback_upstream=proxy.allow_loopback_upstream,
            )
        except UpstreamBlockedError as exc:
            self._send_proxy_error(403, exc.code, exc.reason)
            return

        fwd_headers: dict[str, str] = {}
        for k, v in raw_in_headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl in _INTERNAL_STRIP_HEADERS or kl == "host":
                continue
            fwd_headers[k] = v
        default_port = 443 if scheme == "https" else 80
        fwd_headers["Host"] = host if port == default_port else f"{host}:{port}"
        if req_body:
            fwd_headers["Content-Length"] = str(len(req_body))

        raw_req_bytes = _format_raw_http_request(
            self.command,
            target_path,
            list(fwd_headers.items()),
            req_body,
        )

        conn: http.client.HTTPConnection | None = None
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(
                    pinned_ip,
                    port,
                    timeout=proxy.upstream_timeout_sec,
                )
            else:
                conn = http.client.HTTPConnection(
                    pinned_ip,
                    port,
                    timeout=proxy.upstream_timeout_sec,
                )
            conn.request(self.command, target_path, body=req_body, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_status = int(resp.status)
            resp_reason = str(resp.reason)
            resp_headers = list(resp.getheaders())
        except OSError as exc:
            self._send_proxy_error(502, "UPSTREAM_CONNECT_ERROR", str(exc))
            return
        finally:
            if conn is not None:
                conn.close()

        latency_us = (time.perf_counter_ns() - start_ns) // 1000

        try:
            proxy.check_redirect_allowed(
                status_code=resp_status,
                headers=resp_headers,
                origin_scheme=scheme,
                origin_host=host,
                origin_port=port,
                origin_path=target_path,
            )
        except UpstreamBlockedError as exc:
            self._send_proxy_error(403, exc.code, exc.reason)
            return

        resp_ct = ""
        for k, v in resp_headers:
            if k.lower() == "content-type":
                resp_ct = v
                break

        raw_resp_bytes = _format_raw_http_response(
            resp_status,
            resp_reason,
            resp_headers,
            resp_body,
        )

        recorded = proxy.recorder.record_exchange(
            method=self.command,
            path=target_path,
            auth_principal_tag=principal,
            status_code=resp_status,
            response_latency_us=latency_us,
            raw_request=raw_req_bytes,
            raw_response=raw_resp_bytes,
            response_body=resp_body,
            response_content_type=resp_ct,
            intent_id=intent_id,
        )

        self.send_response(resp_status, resp_reason)
        for k, v in resp_headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl == "content-length":
                continue
            self.send_header(k, v)
        self.send_header(EXCHANGE_ID_HEADER, str(recorded["exchange_id"]))
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp_body)

    def _send_proxy_error(self, status: int, code: str, reason: str) -> None:
        payload = json.dumps({"error": code, "reason": reason}, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header(PROXY_ERROR_HEADER, code)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = _handle_all
    do_POST = _handle_all
    do_PUT = _handle_all
    do_PATCH = _handle_all
    do_DELETE = _handle_all
    do_HEAD = _handle_all
    do_OPTIONS = _handle_all


# ── Sub-2 KiB Cognitive Traffic Lens (proxy_traffic_slice) ───────────────────


def _is_2xx(status: int) -> bool:
    return 200 <= status < 300


def _route_looks_privileged(route: str) -> bool:
    lowered = route.lower()
    return any(tok in lowered for tok in _PRIVILEGED_ROUTE_TOKENS)


def _detect_principal_anomalies(
    route: str,
    principals: Mapping[str, Mapping[str, Any]],
) -> list[str]:
    anomalies: list[str] = []
    anon = principals.get("anon")
    tenant_a = principals.get("tenant_a")
    tenant_b = principals.get("tenant_b")
    admin = principals.get("admin")

    # 1. Anonymous access to privileged/admin route or matching admin skeleton
    if anon and _is_2xx(int(anon["status"])):
        if _route_looks_privileged(route):
            anomalies.append("BFLA_ANON_2XX_ON_PRIVILEGED_ROUTE")
        elif (
            admin
            and _is_2xx(int(admin["status"]))
            and anon["simhash"] == admin["simhash"]
        ):
            anomalies.append("BFLA_ANON_MATCHES_ADMIN_SKELETON")
        elif (
            "{id}" in route
            and tenant_a
            and _is_2xx(int(tenant_a["status"]))
            and anon["simhash"] == tenant_a["simhash"]
        ):
            anomalies.append("BOLA_ANON_MATCHES_TENANT_SKELETON")

    # 2. Cross-tenant BOLA / IDOR: tenant_b matches tenant_a 2xx structural skeleton
    if (
        tenant_a
        and tenant_b
        and _is_2xx(int(tenant_a["status"]))
        and _is_2xx(int(tenant_b["status"]))
        and tenant_a["simhash"] == tenant_b["simhash"]
    ):
        anon_also_matches = (
            anon is not None
            and _is_2xx(int(anon["status"]))
            and anon["simhash"] == tenant_a["simhash"]
            and "{id}" not in route
            and not _route_looks_privileged(route)
        )
        if not anon_also_matches:
            anomalies.append("BOLA_CROSS_TENANT_SAME_SIMHASH")

    # 3. Tenant accessing admin route / matching admin skeleton
    if admin and _is_2xx(int(admin["status"])):
        for tag, obs in (("tenant_a", tenant_a), ("tenant_b", tenant_b)):
            if (
                obs is not None
                and _is_2xx(int(obs["status"]))
                and obs["simhash"] == admin["simhash"]
                and _route_looks_privileged(route)
            ):
                anomalies.append(f"BFLA_{tag.upper()}_MATCHES_ADMIN")

    return anomalies


def _parse_raw_http_artifact(raw: bytes) -> tuple[list[tuple[str, str]], str]:
    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    if idx == -1:
        return [], raw.decode("utf-8", errors="replace")
    head_text = raw[:idx].decode("utf-8", errors="replace")
    body_text = raw[idx + len(sep) :].decode("utf-8", errors="replace")
    headers: list[tuple[str, str]] = []
    for line in head_text.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return headers, body_text


def _search_single_exchange(
    row: Mapping[str, Any],
    *,
    artifacts_dir: Path | None,
    query: str | None,
) -> list[str]:
    snippets: list[str] = []
    q = (query or "").strip()
    q_lower = q.lower()
    is_prefix = q_lower.endswith("*") and len(q_lower) > 1
    q_prefix = q_lower[:-1] if is_prefix else ""

    def _add(snip: str) -> None:
        clean = snip.replace("\r", " ").replace("\n", " ").strip()[:96]
        if clean and clean not in snippets:
            snippets.append(clean)

    if q and q_lower in str(row.get("normalized_route", "")).lower():
        _add(f"route:{row['normalized_route']}")
    if q and q_lower in str(row.get("query_keys_sorted", "")).lower():
        _add(f"query:{row['query_keys_sorted']}")

    if artifacts_dir is None:
        return snippets

    for field, label in (("resp_artifact_sha256", "resp"), ("req_artifact_sha256", "req")):
        sha = str(row.get(field) or "")
        if not sha:
            continue
        artifact_path = artifacts_dir / sha
        if not artifact_path.is_file():
            continue
        headers, body_text = _parse_raw_http_artifact(artifact_path.read_bytes())

        for hk, hv in headers:
            hkl = hk.lower()
            hv_line = f"{hk}: {hv}"
            if q:
                if (is_prefix and hkl.startswith(q_prefix)) or (
                    not is_prefix and (q_lower in hkl or q_lower in hv.lower())
                ):
                    _add(f"{label}_hdr:{hv_line}")
            else:
                if hkl in _DEFAULT_INTERESTING_HEADERS or any(
                    hkl.startswith(pref) for pref in _DEFAULT_INTERESTING_HEADER_PREFIXES
                ):
                    _add(f"{label}_hdr:{hv_line}")

        if q:
            if not is_prefix:
                pos = body_text.lower().find(q_lower)
                if pos != -1:
                    start = max(0, pos - 16)
                    end = min(len(body_text), pos + len(q) + 32)
                    _add(f"{label}_body:{body_text[start:end]}")
        else:
            for match in _DEFAULT_BODY_TOKEN_RE.finditer(body_text):
                start = max(0, match.start() - 8)
                end = min(len(body_text), match.end() + 32)
                _add(f"{label}_tok:{body_text[start:end]}")
                if len(snippets) >= 4:
                    break

    return snippets[:4]


def _serialized_utf8_len(payload: Mapping[str, Any]) -> int:
    """Measure standard JSON UTF-8 byte length (conservative upper bound for compact JSON)."""
    return len(json.dumps(payload, sort_keys=True).encode("utf-8"))


def _enforce_prefix_guard(
    payload: dict[str, Any],
    *,
    list_key: str,
    max_bytes: int,
    spill_dir: Path,
) -> dict[str, Any]:
    if _serialized_utf8_len(payload) <= max_bytes:
        return payload

    full_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    spill_sha = _spill_bytes(spill_dir, full_bytes)

    truncated = dict(payload)
    items = list(payload.get(list_key, []))
    truncated["truncated"] = True
    truncated["spill_artifact_sha256"] = spill_sha
    truncated[list_key] = items

    # Binary search maximum item count that fits within max_bytes.
    lo = 0
    hi = len(items)
    best = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        truncated[list_key] = items[:mid]
        if _serialized_utf8_len(truncated) <= max_bytes:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    truncated[list_key] = items[:best]

    # Guard against extraordinarily long query strings even when list is empty.
    if _serialized_utf8_len(truncated) > max_bytes and isinstance(truncated.get("query"), str):
        truncated["query"] = truncated["query"][:32]

    return truncated


def proxy_traffic_slice(
    traffic_parquet_path: Path,
    *,
    mode: Literal["compare_principals", "search_headers_or_tokens"],
    artifacts_dir: Path | None = None,
    route_filter: str | None = None,
    query: str | None = None,
    max_bytes: int = 2048,
) -> dict[str, Any]:
    """Sub-2 KiB cognitive lens over ``traffic.parquet`` and spilled artifacts.

    Enforces a hard ``<= max_bytes`` (default ``2048``) UTF-8 JSON budget by
    truncating rows and spilling the full untruncated payload to
    ``artifacts_dir/<sha256>`` when needed.
    """
    parquet_path = Path(traffic_parquet_path)
    rows: list[dict[str, Any]] = []
    if parquet_path.exists():
        _, rows = read_parquet(parquet_path)

    if route_filter:
        rows = [r for r in rows if route_filter in str(r.get("normalized_route", ""))]

    spill_dir = (
        Path(artifacts_dir)
        if artifacts_dir is not None
        else parquet_path.parent / ".praxis" / "artifacts"
    )

    if mode == "compare_principals":
        grouped: dict[tuple[str, str], dict[str, dict[str, Any]]] = defaultdict(dict)
        for row in rows:
            key = (str(row["method"]), str(row["normalized_route"]))
            principal = str(row["auth_principal_tag"])
            grouped[key][principal] = {
                "status": int(row["status_code"]),
                "simhash": str(row["body_structural_simhash"]),
                "exchange_id": str(row["exchange_id"]),
            }

        route_entries: list[dict[str, Any]] = []
        for (method, route), principal_map in sorted(grouped.items()):
            anomalies = _detect_principal_anomalies(route, principal_map)
            compact_principals = {
                p: {
                    "s": obs["status"],
                    "h": obs["simhash"],
                    "x": obs["exchange_id"],
                }
                for p, obs in sorted(principal_map.items())
            }
            route_entries.append(
                {
                    "method": method,
                    "route": route,
                    "principals": compact_principals,
                    "anomalies": anomalies,
                }
            )

        # Surface anomalous routes first so truncation never hides active findings.
        route_entries.sort(key=lambda e: (0 if e["anomalies"] else 1, e["method"], e["route"]))

        result: dict[str, Any] = {
            "mode": "compare_principals",
            "total_exchanges": len(rows),
            "total_routes": len(route_entries),
            "anomalies_count": sum(1 for e in route_entries if e["anomalies"]),
            "routes": route_entries,
            "truncated": False,
            "spill_artifact_sha256": None,
        }
        return _enforce_prefix_guard(
            result,
            list_key="routes",
            max_bytes=max_bytes,
            spill_dir=spill_dir,
        )

    if mode == "search_headers_or_tokens":
        matches: list[dict[str, Any]] = []
        for row in rows:
            snippets = _search_single_exchange(
                row,
                artifacts_dir=artifacts_dir,
                query=query,
            )
            if snippets:
                matches.append(
                    {
                        "exchange_id": str(row["exchange_id"]),
                        "method": str(row["method"]),
                        "route": str(row["normalized_route"]),
                        "principal": str(row["auth_principal_tag"]),
                        "status": int(row["status_code"]),
                        "matches": snippets,
                        "resp_sha256": str(row["resp_artifact_sha256"])[:16],
                    }
                )

        result = {
            "mode": "search_headers_or_tokens",
            "query": query or "default_headers_and_tokens",
            "total_exchanges": len(rows),
            "total_matches": len(matches),
            "matches": matches,
            "truncated": False,
            "spill_artifact_sha256": None,
        }
        return _enforce_prefix_guard(
            result,
            list_key="matches",
            max_bytes=max_bytes,
            spill_dir=spill_dir,
        )

    raise ValueError(f"unsupported proxy_traffic_slice mode: {mode!r}")


# ── Mandatory p6 Verbatim Exchange Binding Verification ──────────────────────


@dataclass(frozen=True, slots=True)
class ExchangeBindingIssue:
    """One finding-to-exchange binding integrity failure."""

    finding_id: str
    reason: str
    exchange_id: str | None = None
    expected_sha256: str | None = None
    actual_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "reason": self.reason,
            "exchange_id": self.exchange_id,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
        }


@dataclass(frozen=True, slots=True)
class ExchangeBindingReport:
    """Verification report for ``validated-findings.json`` exchange bindings."""

    ok: bool
    checked_count: int
    skipped_non_app_service: int
    issues: tuple[ExchangeBindingIssue, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_count": self.checked_count,
            "skipped_non_app_service": self.skipped_non_app_service,
            "issues": [issue.to_dict() for issue in self.issues],
        }


def _norm_sha256(value: object) -> str:
    if not isinstance(value, str):
        return ""
    s = value.strip().lower()
    if s.startswith("sha256:"):
        s = s[len("sha256:") :]
    return s


def _extract_binding_pairs(finding: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Extract ``(exchange_id, resp_artifact_sha256)`` pairs from a finding dict."""
    raw_list = finding.get("exchange_bindings")
    if isinstance(raw_list, list) and raw_list:
        pairs: list[tuple[str, str]] = []
        for entry in raw_list:
            if isinstance(entry, Mapping):
                ex_id = str(entry.get("exchange_id") or "").strip()
                sha = _norm_sha256(entry.get("resp_artifact_sha256"))
                pairs.append((ex_id, sha))
        if pairs:
            return pairs

    containers: list[Mapping[str, Any]] = [finding]
    for nested_key in ("proxy_binding", "traffic_binding", "evidence"):
        nested = finding.get(nested_key)
        if isinstance(nested, Mapping):
            containers.append(nested)

    ex_id = ""
    sha = ""
    for container in containers:
        if not ex_id and container.get("exchange_id"):
            ex_id = str(container["exchange_id"]).strip()
        if not sha and container.get("resp_artifact_sha256"):
            sha = _norm_sha256(container["resp_artifact_sha256"])
    return [(ex_id, sha)]


def verify_finding_exchange_bindings(
    findings: Sequence[Mapping[str, Any]],
    traffic_parquet_path: Path,
    *,
    artifacts_dir: Path | None = None,
) -> ExchangeBindingReport:
    """Verify every ``app_service`` finding references a valid exchange in ``traffic.parquet``.

    Enforces Section 7.2 mandatory ``p6`` verbatim binding: every ``app_service``
    finding must reference an ``exchange_id`` and matching ``resp_artifact_sha256``
    recorded in ``traffic.parquet`` (and optionally present in ``artifacts_dir``).
    """
    parquet_path = Path(traffic_parquet_path)
    issues: list[ExchangeBindingIssue] = []
    checked = 0
    skipped = 0

    app_findings: list[tuple[str, Mapping[str, Any]]] = []
    for idx, finding in enumerate(findings):
        substrate = str(finding.get("substrate") or finding.get("target_substrate") or "").strip()
        if substrate != "app_service":
            skipped += 1
            continue
        fid = str(finding.get("finding_id") or finding.get("id") or f"finding[{idx}]")
        app_findings.append((fid, finding))

    if not app_findings:
        return ExchangeBindingReport(
            ok=True,
            checked_count=0,
            skipped_non_app_service=skipped,
            issues=(),
        )

    if not parquet_path.exists():
        for fid, _ in app_findings:
            issues.append(
                ExchangeBindingIssue(
                    finding_id=fid,
                    reason="TRAFFIC_PARQUET_MISSING",
                )
            )
        return ExchangeBindingReport(
            ok=False,
            checked_count=len(app_findings),
            skipped_non_app_service=skipped,
            issues=tuple(issues),
        )

    _, rows = read_parquet(parquet_path)
    by_exchange_id: dict[str, Mapping[str, Any]] = {
        str(row["exchange_id"]): row for row in rows
    }

    for fid, finding in app_findings:
        checked += 1
        pairs = _extract_binding_pairs(finding)
        for ex_id, expected_sha in pairs:
            if not ex_id:
                issues.append(
                    ExchangeBindingIssue(
                        finding_id=fid,
                        reason="MISSING_EXCHANGE_ID",
                    )
                )
                continue
            if not expected_sha:
                issues.append(
                    ExchangeBindingIssue(
                        finding_id=fid,
                        reason="MISSING_RESP_ARTIFACT_SHA256",
                        exchange_id=ex_id,
                    )
                )
                continue
            recorded = by_exchange_id.get(ex_id)
            if recorded is None:
                issues.append(
                    ExchangeBindingIssue(
                        finding_id=fid,
                        reason="UNKNOWN_EXCHANGE_ID",
                        exchange_id=ex_id,
                        expected_sha256=expected_sha,
                    )
                )
                continue
            actual_sha = _norm_sha256(recorded.get("resp_artifact_sha256"))
            if actual_sha != expected_sha:
                issues.append(
                    ExchangeBindingIssue(
                        finding_id=fid,
                        reason="RESP_ARTIFACT_SHA256_MISMATCH",
                        exchange_id=ex_id,
                        expected_sha256=expected_sha,
                        actual_sha256=actual_sha,
                    )
                )
                continue
            if artifacts_dir is not None:
                art_path = Path(artifacts_dir) / actual_sha
                if not art_path.is_file():
                    issues.append(
                        ExchangeBindingIssue(
                            finding_id=fid,
                            reason="MISSING_SPILLED_ARTIFACT",
                            exchange_id=ex_id,
                            expected_sha256=expected_sha,
                        )
                    )
                else:
                    disk_sha = hashlib.sha256(art_path.read_bytes()).hexdigest()
                    if disk_sha != actual_sha:
                        issues.append(
                            ExchangeBindingIssue(
                                finding_id=fid,
                                reason="SPILLED_ARTIFACT_DIGEST_MISMATCH",
                                exchange_id=ex_id,
                                expected_sha256=actual_sha,
                                actual_sha256=disk_sha,
                            )
                        )

    return ExchangeBindingReport(
        ok=len(issues) == 0,
        checked_count=checked,
        skipped_non_app_service=skipped,
        issues=tuple(issues),
    )
