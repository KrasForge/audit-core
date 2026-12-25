"""The MCP server over HTTP, for the audit-core pod on :8350. (AUDIT-212)

Over stdio the caller is the user who started the server, and may name any path
the user can read. Over HTTP the caller is another service, so four things that
stdio takes for granted are decided here:

* **who calls**: a bearer token, and mutual TLS unless bound to this machine.
  The token file holds SHA-256 digests: the pod reads hostile repositories, and
  a file it can be tricked into printing should not be a credential;
* **which files**: only those in the workspace (:class:`Workspace`), after links
  are resolved, for every string argument of every tool;
* **how a target gets in**: the pod has no egress and cannot clone, so a caller
  uploads a git bundle or a tar (``PUT /targets/<name>``);
* **whether it is alive**: ``/health`` answers from a thread of its own, whatever
  the server is doing. A pod killed in the middle of every long run would never
  finish one.

Tools run one after another (:mod:`audit_core.mcp_worker`), which suits a pod that
is sized for one audit.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import signal
import ssl
import stat
import tarfile
import tempfile
import threading
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

from audit_core.mcp_phases import CLIENT_KEY
from audit_core.reproduction_receipt import (
    RECEIPT_SCHEMA,
    KeyRingStore,
    TrustedKeyRing,
    verify_receipt,
)
from audit_core.reviewer_cards import finding_digest

logger = logging.getLogger("audit_core.http")

PORT = 8350
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_FINDING_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
MAX_UPLOAD = 256 * 1024 * 1024
MAX_VALIDATE_BODY = 32 * 1024 * 1024
MAX_UNPACKED = 2 * 1024 * 1024 * 1024
MAX_MEMBERS = 200_000
BUNDLE, TAR = "application/x-git-bundle", "application/x-tar"
FOLLOW_SECONDS = 30.0
PRAXIS_REQUEST_SCHEMA = "praxis.validation-request"
PRAXIS_RESULT_SCHEMA = "praxis.validation-result"

#: Raises :class:`Refused` for a call's arguments.
Check = Callable[[dict[str, Any]], None]


class Refused(ValueError):
    """The request is not allowed; the text is fit for the caller."""


# ── who ──────────────────────────────────────────────────────────────────────


class Clients:
    """``{"<sha256 of the token>": {"client_id": "..."}}`` from a file.

    A changed file counts from the next request. One that cannot be read lets
    nobody in.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._stamp: tuple[int, int] | None = None
        self._known: dict[str, str] = {}

    def load(self) -> None:
        found = self.path.stat()
        stamp = (found.st_mtime_ns, found.st_ino)
        if stamp == self._stamp:
            return
        if stat.S_IMODE(found.st_mode) & 0o007:
            raise Refused(f"{self.path} may be read by everybody")
        known = {}
        for digest, entry in json.loads(self.path.read_text(encoding="utf-8")).items():
            if not _DIGEST.match(digest):
                raise Refused(f"{self.path} must hold SHA-256 digests, not tokens")
            known[digest] = str(entry["client_id"])
        if not known:
            raise Refused(f"{self.path} names no client")
        self._known, self._stamp = known, stamp

    def who(self, token: str) -> str | None:
        try:
            self.load()
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._stamp, self._known = None, {}
        given = hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()
        found = None
        for digest, client in self._known.items():  # all of them: the time tells nothing
            if hmac.compare_digest(digest, given):
                found = client
        return found


class Guard:
    """Lets a request through only with a known token. It reads no body."""

    def __init__(self, inner: ASGIApp, clients: Clients) -> None:
        self.inner, self.clients = inner, clients

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.inner(scope, receive, send)
            return
        given = [v for k, v in scope["headers"] if k == b"authorization"]
        kind, _, token = (given[0] if len(given) == 1 else b"").decode("latin-1").partition(" ")
        client = self.clients.who(token.strip()) if kind.lower() == "bearer" else None
        if client is None:
            await Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})(
                scope, receive, send)
            return
        logger.info("%s %s %s", client, scope["method"], scope["path"])
        await self.inner({**scope, CLIENT_KEY: client}, receive, send)


# ── which files ──────────────────────────────────────────────────────────────


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


class Workspace:
    """The one folder tree a remote caller may name."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve(strict=True)

    def _inside(self, path: Path) -> bool:
        return path == self.root or self.root in path.parents

    def escaping_link(self, folder: Path) -> str:
        """The first link below *folder* that leaves the workspace, or ``""``."""
        for here, folders, files in os.walk(folder):
            for name in (*folders, *files):
                path = Path(here, name)
                if path.is_symlink() and not self._inside(path.resolve()):
                    return str(path.relative_to(folder))
        return ""

    def check(self, arguments: dict[str, Any]) -> None:
        """Raise :class:`Refused` if *arguments* name a file outside.

        A top-level argument that looks like a path must be inside. Text deeper
        in a structure may start with a slash without being one (``/// @notice``),
        so there only a path that exists is refused.
        """
        for name, value in arguments.items():
            top = value.split(",") if isinstance(value, str) else []
            for text in top:
                self._check(name, text.strip(), strict=True)
            if not isinstance(value, str):
                for text in _strings(value):
                    self._check(name, text.strip(), strict=False)
        repo = arguments.get("repo")
        if isinstance(repo, str) and repo:
            folder = (self.root / repo).resolve()
            if folder.is_dir() and (link := self.escaping_link(folder)):
                raise Refused(f"repo holds a link that leaves the workspace: {link}")

    def _check(self, name: str, text: str, *, strict: bool) -> None:
        if text.lower().startswith("file:"):
            raise Refused(f"{name}: file URLs are not served")
        if not text or "\0" in text or "\n" in text or len(text) > 4096:
            return
        looks = text.startswith(("/", "~")) or ".." in text.replace("\\", "/").split("/")
        try:
            path = (self.root / Path(text).expanduser()).resolve()
            outside = not self._inside(path) and (strict and looks or path.exists())
        except (OSError, RuntimeError, ValueError):
            outside = looks and strict
        if outside:
            raise Refused(f"{name}: {text[:200]!r} is outside the workspace {self.root}")


# ── how a target gets in ─────────────────────────────────────────────────────


def _members(archive: tarfile.TarFile) -> Iterable[tarfile.TarInfo]:
    size = 0
    for number, member in enumerate(archive):
        size += max(member.size, 0)
        if number >= MAX_MEMBERS or size > MAX_UNPACKED:
            raise Refused("the archive unpacks to too much")
        # An uploaded .git/config may name programs that git then starts,
        # outside any sandbox. History comes in as a bundle instead.
        if ".git" in Path(member.name).parts:
            raise Refused("the archive holds .git; send history as a git bundle")
        yield member


def unpack(upload: Path, kind: str, into: Path) -> None:
    """Fill the new folder *into* from an uploaded target."""
    if kind == TAR:
        into.mkdir()
        try:
            with tarfile.open(upload) as archive:
                # "data" refuses absolute names, links outside and devices.
                archive.extractall(into, members=_members(archive), filter="data")
        except tarfile.TarError as exc:
            raise Refused(f"not a usable tar: {exc}") from None
        return
    from audit_core.runner import run

    # A clone writes its own config, so nothing in the bundle can name a program.
    done = run(["git", "-c", "core.symlinks=true", "clone", "--quiet",
                "--template=", str(upload), str(into)], cwd=into.parent, timeout=600)
    if done.returncode != 0:
        raise Refused(f"not a usable git bundle: {(done.stderr or '').strip()[-300:]}")
    # It names the deleted upload, and scoping would report it as the repository.
    run(["git", "remote", "remove", "origin"], cwd=into, timeout=60)


def store_target(upload: Path, kind: str, name: str, workspace: Workspace) -> Path:
    """Unpack beside the final place and move, so a half target is never seen."""
    if not _NAME.match(name):
        raise Refused("a target name is letters, digits, '.', '_' and '-'")
    targets = workspace.root / "targets"
    targets.mkdir(exist_ok=True)
    final = targets / name
    if final.exists():
        raise FileExistsError(name)
    with tempfile.TemporaryDirectory(prefix=".incoming-", dir=targets) as holder:
        fresh = Path(holder) / "target"
        unpack(upload, kind, fresh)
        if link := workspace.escaping_link(fresh):
            raise Refused(f"the target holds a link that leaves the workspace: {link}")
        fresh.rename(final)
    return final


def _put_target(workspace: Workspace) -> Any:
    async def put(request: Request) -> Response:
        kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if kind not in (BUNDLE, TAR):
            return JSONResponse({"error": f"send {BUNDLE} or {TAR}"}, 415)
        with tempfile.TemporaryDirectory(prefix="audit-core-upload-") as folder:
            upload, size = Path(folder) / "upload", 0
            with upload.open("wb") as out:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        return JSONResponse({"error": f"larger than {MAX_UPLOAD} bytes"}, 413)
                    out.write(chunk)
            try:
                path = await asyncio.to_thread(
                    store_target, upload, kind, request.path_params["name"], workspace)
            except FileExistsError:
                return JSONResponse({"error": "a target of this name exists"}, 409)
            except (Refused, OSError, EOFError) as exc:
                return JSONResponse({"error": str(exc)[:500]}, 422)
        return JSONResponse({"repo": str(path)}, 201)
    return put


def _delete_target(workspace: Workspace) -> Any:
    async def delete(request: Request) -> Response:
        name = request.path_params["name"]
        path = workspace.root / "targets" / name
        if not _NAME.match(name) or path.is_symlink() or not path.is_dir():
            return JSONResponse({"error": "no such target"}, 404)
        await asyncio.to_thread(shutil.rmtree, path)
        return Response(status_code=204)
    return delete


# ── upstream finding digests & receipt validation (BASANOS-102) ──────────────


def _candidate_output_dirs(
    workspace: Workspace, engagement: str | None = None
) -> list[tuple[Path, str | None]]:
    """Confined output directories inside *workspace* that may hold Phase 7 findings."""
    raw: list[tuple[Path, str | None]] = []
    if engagement is not None:
        raw.extend([
            (workspace.root / "targets" / f"{engagement}-audit-output", engagement),
            (workspace.root / "targets" / engagement / "audit-output", engagement),
            (workspace.root / "engagements" / engagement, engagement),
            (workspace.root / f"{engagement}-audit-output", engagement),
            (workspace.root / engagement, engagement),
            (workspace.root, engagement),
        ])
    else:
        raw.append((workspace.root, workspace.root.name))
        raw.append((workspace.root / "audit-output", workspace.root.name))
        targets = workspace.root / "targets"
        if targets.is_dir() and not targets.is_symlink():
            for child in sorted(targets.iterdir()):
                if child.is_symlink() or not child.is_dir():
                    continue
                if child.name.endswith("-audit-output"):
                    raw.append((child, child.name.removesuffix("-audit-output")))
                else:
                    raw.append((child / "audit-output", child.name))
        engagements = workspace.root / "engagements"
        if engagements.is_dir() and not engagements.is_symlink():
            for child in sorted(engagements.iterdir()):
                if not child.is_symlink() and child.is_dir():
                    raw.append((child, child.name))

    seen: set[Path] = set()
    confined: list[tuple[Path, str | None]] = []
    for candidate, eng in raw:
        try:
            if candidate.is_symlink() or not candidate.is_dir():
                continue
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if not workspace._inside(resolved) or resolved in seen:
            continue
        seen.add(resolved)
        confined.append((resolved, eng))
    return confined


def _lookup_finding_digest(
    workspace: Workspace,
    finding_id: str,
    *,
    engagement: str | None = None,
) -> tuple[int, dict[str, str]]:
    """Resolve canonical upstream digest for *finding_id* inside *workspace*."""
    if not _FINDING_ID.match(finding_id):
        return 404, {"error": "finding not found"}
    matches: list[dict[str, str]] = []
    corrupt_error: str | None = None
    for out_dir, eng in _candidate_output_dirs(workspace, engagement):
        try:
            found = finding_digest(out_dir, finding_id, engagement=eng)
        except (OSError, ValueError) as exc:
            corrupt_error = str(exc)
            continue
        if found is not None:
            matches.append(found)
    if not matches:
        if corrupt_error is not None:
            return 422, {"error": f"unreadable findings artifact: {corrupt_error}"}
        return 404, {"error": "finding not found"}
    distinct_digests = {m["artifactSha256"] for m in matches}
    if len(distinct_digests) > 1:
        return 409, {"error": "ambiguous findingId across multiple engagements; pass ?engagement="}
    return 200, matches[0]


def _get_finding_digest(workspace: Workspace) -> Any:
    async def get_digest(request: Request) -> Response:
        if request.method != "GET":
            return Response(status_code=405, headers={"Allow": "GET"})
        finding_id = request.path_params["finding_id"]
        engagement = request.query_params.get("engagement")
        if engagement is not None and not _NAME.match(engagement):
            return JSONResponse({"error": "invalid engagement name"}, 400)
        status, payload = await asyncio.to_thread(
            _lookup_finding_digest, workspace, finding_id, engagement=engagement
        )
        return JSONResponse(payload, status_code=status)

    return get_digest


def _resolve_key_ring(
    trusted_keys: KeyRingStore | TrustedKeyRing | Path | None,
) -> TrustedKeyRing | None:
    if trusted_keys is None:
        return None
    if isinstance(trusted_keys, TrustedKeyRing):
        return trusted_keys
    if isinstance(trusted_keys, Path):
        return KeyRingStore(trusted_keys).load()
    return trusted_keys.load()


def _praxis_verdict(
    asked: Mapping[str, Any],
    *,
    status: str,
    reason: str,
    stdout: str = "",
) -> dict[str, Any]:
    check = asked["check"]
    return {
        "schema": PRAXIS_RESULT_SCHEMA,
        "schema_version": 1,
        "process_id": asked["process_id"],
        "attempt_id": asked["attempt_id"],
        "snapshot_id": asked["snapshot_id"],
        "check_id": check["check_id"],
        "status": status,
        "reason": reason,
        "stdout": stdout,
    }


def _validate_praxis_request(
    body: Mapping[str, Any],
    key_ring: TrustedKeyRing | None,
) -> tuple[int, dict[str, Any]]:
    if type(body.get("schema_version")) is not int or body["schema_version"] != 1:
        return 422, {"error": "unsupported praxis.validation-request schema_version"}
    for field in ("process_id", "attempt_id", "snapshot_id"):
        if not isinstance(body.get(field), str) or not body[field]:
            return 422, {"error": f"missing or invalid {field}"}
    check = body.get("check")
    if not isinstance(check, Mapping) or not isinstance(check.get("check_id"), str) or not check["check_id"]:
        return 422, {"error": "missing or invalid check.check_id"}
    raw_files = body.get("files")
    if not isinstance(raw_files, list):
        return 422, {"error": "missing or invalid files list"}

    if key_ring is None:
        return 200, _praxis_verdict(
            body,
            status="fail",
            reason="basanos.trusted_keys.unconfigured",
            stdout="trusted_keys.json is not configured or unreadable",
        )

    decoded_files: dict[str, bytes] = {}
    for idx, entry in enumerate(raw_files):
        if not isinstance(entry, Mapping):
            return 200, _praxis_verdict(
                body, status="fail", reason="basanos.file.invalid", stdout=f"files[{idx}] is not an object"
            )
        rel = entry.get("path")
        claimed_sha = entry.get("sha256")
        b64 = entry.get("content_base64")
        if not (isinstance(rel, str) and rel and isinstance(claimed_sha, str) and isinstance(b64, str)):
            return 200, _praxis_verdict(
                body, status="fail", reason="basanos.file.invalid", stdout=f"files[{idx}] is incomplete"
            )
        try:
            raw = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError):
            return 200, _praxis_verdict(
                body, status="fail", reason="basanos.file.invalid_base64", stdout=f"{rel}: invalid base64"
            )
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != claimed_sha:
            return 200, _praxis_verdict(
                body,
                status="fail",
                reason="basanos.file.digest_mismatch",
                stdout=f"{rel}: sha256 mismatch",
            )
        decoded_files[rel] = raw

    params = check.get("parameters")
    params_map: Mapping[str, Any] = params if isinstance(params, Mapping) else {}
    target_paths: list[str] = []
    if isinstance(params_map.get("receipt"), str):
        target_paths = [params_map["receipt"]]
    elif isinstance(params_map.get("receipt_path"), str):
        target_paths = [params_map["receipt_path"]]
    elif isinstance(params_map.get("receipts"), list) and params_map["receipts"]:
        if not all(isinstance(p, str) and p for p in params_map["receipts"]):
            return 200, _praxis_verdict(
                body, status="fail", reason="basanos.parameters.invalid", stdout="invalid receipts list"
            )
        target_paths = list(params_map["receipts"])

    candidates: list[tuple[str, object]] = []
    if target_paths:
        for path in target_paths:
            if path not in decoded_files:
                return 200, _praxis_verdict(
                    body,
                    status="fail",
                    reason="basanos.receipt.missing",
                    stdout=f"required receipt not present in snapshot: {path}",
                )
            try:
                candidates.append((path, json.loads(decoded_files[path].decode("utf-8"))))
            except (UnicodeDecodeError, ValueError) as exc:
                return 200, _praxis_verdict(
                    body,
                    status="fail",
                    reason="basanos.receipt.invalid_json",
                    stdout=f"{path}: {exc}",
                )
    else:
        for path, raw in sorted(decoded_files.items()):
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                continue
            if isinstance(parsed, Mapping) and parsed.get("schema") == RECEIPT_SCHEMA:
                candidates.append((path, parsed))
        if not candidates:
            return 200, _praxis_verdict(
                body,
                status="fail",
                reason="basanos.receipt.missing",
                stdout="snapshot contains no basanos.reproduction-receipt-v1 file",
            )

    expected_finding = params_map.get("expected_finding_id")
    expected_substrate = params_map.get("expected_substrate")
    expected_target = params_map.get("expected_target_digest")

    verified_ids: list[str] = []
    for path, receipt_obj in candidates:
        verdict = verify_receipt(receipt_obj, key_ring, require_reproduced=True)
        if not verdict.ok:
            return 200, _praxis_verdict(
                body,
                status="fail",
                reason=f"basanos.receipt.{verdict.code}",
                stdout=f"{path}: {verdict.reason}",
            )
        assert isinstance(receipt_obj, Mapping)
        if expected_finding is not None and receipt_obj.get("findingId") != expected_finding:
            return 200, _praxis_verdict(
                body,
                status="fail",
                reason="basanos.receipt.binding_mismatch",
                stdout=f"{path}: findingId {receipt_obj.get('findingId')!r} != {expected_finding!r}",
            )
        if expected_substrate is not None and receipt_obj.get("substrate") != expected_substrate:
            return 200, _praxis_verdict(
                body,
                status="fail",
                reason="basanos.receipt.binding_mismatch",
                stdout=f"{path}: substrate {receipt_obj.get('substrate')!r} != {expected_substrate!r}",
            )
        if expected_target is not None and receipt_obj.get("targetDigest") != expected_target:
            return 200, _praxis_verdict(
                body,
                status="fail",
                reason="basanos.receipt.binding_mismatch",
                stdout=f"{path}: targetDigest mismatch",
            )
        verified_ids.append(f"{path}({verdict.receipt_id})")

    return 200, _praxis_verdict(
        body,
        status="pass",
        reason="basanos.reproduction_receipt.verified",
        stdout=f"verified {', '.join(verified_ids)}",
    )


def _post_validate(trusted_keys: KeyRingStore | TrustedKeyRing | Path | None) -> Any:
    async def validate(request: Request) -> Response:
        if request.method != "POST":
            return Response(status_code=405, headers={"Allow": "POST"})
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_VALIDATE_BODY:
                return JSONResponse({"error": f"larger than {MAX_VALIDATE_BODY} bytes"}, 413)
            chunks.append(chunk)
        try:
            body = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return JSONResponse({"error": "request body must be valid UTF-8 JSON"}, 400)
        if not isinstance(body, Mapping):
            return JSONResponse({"error": "request body must be a JSON object"}, 400)

        key_ring = await asyncio.to_thread(_resolve_key_ring, trusted_keys)
        if body.get("schema") == PRAXIS_REQUEST_SCHEMA:
            status, payload = await asyncio.to_thread(_validate_praxis_request, body, key_ring)
            return JSONResponse(payload, status_code=status)

        candidate = body["receipt"] if "receipt" in body and len(body) == 1 else body
        if key_ring is None:
            receipt_id = candidate.get("receiptId") if isinstance(candidate, Mapping) else None
            finding_id = candidate.get("findingId") if isinstance(candidate, Mapping) else None
            substrate = candidate.get("substrate") if isinstance(candidate, Mapping) else None
            return JSONResponse(
                {
                    "schema": "basanos.validation-result/v1",
                    "status": "fail",
                    "valid": False,
                    "code": "trusted_keys_unconfigured",
                    "reason": "trusted_keys.json is not configured or unreadable",
                    "receiptId": receipt_id if isinstance(receipt_id, str) else None,
                    "findingId": finding_id if isinstance(finding_id, str) else None,
                    "substrate": substrate if isinstance(substrate, str) else None,
                    "keyId": None,
                    "payloadSha256": None,
                },
                status_code=200,
            )

        verdict = await asyncio.to_thread(
            verify_receipt, candidate, key_ring, require_reproduced=True
        )
        return JSONResponse(verdict.to_dict(), status_code=200)

    return validate


# ── the server ───────────────────────────────────────────────────────────────


async def health(_: Request) -> Response:
    return JSONResponse({"status": "ok"})


def application(
    mcp: Any,
    clients: Clients,
    workspace: Workspace,
    *,
    trusted_keys: KeyRingStore | TrustedKeyRing | Path | None = None,
) -> Starlette:
    """``/mcp``, ``/targets/<name>``, ``/v1/findings/<id>/digest``, and ``/v1/validate`` behind the token; ``/health`` in front."""
    from mcp.server.transport_security import TransportSecuritySettings

    # That check stops a browser page from reaching a local server without a
    # credential. Here every request needs one.
    protocol = mcp.streamable_http_app(transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False))
    target = "/targets/{name}"
    inner = Starlette(routes=[
        Route(target, _put_target(workspace), methods=["PUT"]),
        Route(target, _delete_target(workspace), methods=["DELETE"]),
        Route(
            "/v1/findings/{finding_id}/digest",
            _get_finding_digest(workspace),
            methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
        ),
        Route(
            "/v1/validate",
            _post_validate(trusted_keys),
            methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
        ),
        Mount("/", app=protocol)])

    @contextlib.asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with mcp.session_manager.run():
            yield

    return Starlette(lifespan=lifespan, routes=[
        Route("/health", health), Mount("/", app=Guard(inner, clients))])


class _Listener(uvicorn.Server):
    """Two share the process, so neither takes the signals."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


async def _follow(context: ssl.SSLContext, cert: Path, key: Path) -> None:
    """A renewed certificate counts for new connections."""
    def stamp() -> list[int]:
        return [p.stat().st_mtime_ns for p in (cert, key)]

    seen = stamp()
    while True:
        await asyncio.sleep(FOLLOW_SECONDS)
        try:
            if (now := stamp()) != seen:
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
                context.load_cert_chain(cert, key)
                seen = now
        except OSError as error:
            logger.warning("the renewed certificate is not usable yet: %s", error)


def _health_thread(host: str, port: int) -> _Listener:
    listener = _Listener(uvicorn.Config(
        Starlette(routes=[Route("/health", health)]), host=host, port=port,
        access_log=False, log_config=None, server_header=False))
    threading.Thread(target=listener.run, name="health", daemon=True).start()
    return listener


async def _serve(app: Starlette, options: argparse.Namespace) -> None:
    tls: dict[str, Any] = {} if options.cert is None else {
        "ssl_certfile": str(options.cert), "ssl_keyfile": str(options.key),
        "ssl_ca_certs": str(options.client_ca), "ssl_cert_reqs": ssl.CERT_REQUIRED}
    config = uvicorn.Config(app, host=options.host, port=options.port, lifespan="on",
                            access_log=False, log_config=None, server_header=False,
                            timeout_graceful_shutdown=30, **tls)
    config.load()
    listener = _Listener(config)
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(
            number, lambda: setattr(listener, "should_exit", True))
    follower = (asyncio.create_task(_follow(config.ssl, options.cert, options.key))
                if config.ssl else None)
    try:
        await listener.serve()
    finally:
        if follower:
            follower.cancel()


def parse(argv: list[str]) -> argparse.Namespace:
    env = os.environ.get

    def path(name: str) -> Path | None:
        return Path(value) if (value := env(name)) else None

    parser = argparse.ArgumentParser(prog="audit-core-mcp --http", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default=env("AUDIT_CORE_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(env("AUDIT_CORE_HTTP_PORT", str(PORT))))
    parser.add_argument("--health-port", type=int,
                        default=int(env("AUDIT_CORE_HEALTH_PORT", "0")),
                        help="/health without TLS, for the kubelet")
    parser.add_argument("--workspace", type=Path, default=path("AUDIT_CORE_WORKSPACE"))
    parser.add_argument("--clients", type=Path, default=path("AUDIT_CORE_CLIENTS_FILE"),
                        help='JSON of {"<sha256 of the token>": {"client_id": "..."}}')
    parser.add_argument("--trusted-keys", type=Path, default=path("AUDIT_CORE_TRUSTED_KEYS_FILE"),
                        help="JSON key ring (basanos.trusted-keys-v1) for POST /v1/validate")
    parser.add_argument("--cert", type=Path, default=path("AUDIT_CORE_TLS_CERT_FILE"))
    parser.add_argument("--key", type=Path, default=path("AUDIT_CORE_TLS_KEY_FILE"))
    parser.add_argument("--client-ca", type=Path, default=path("AUDIT_CORE_TLS_CLIENT_CA_FILE"))
    options = parser.parse_args(argv)
    if options.clients is None or options.workspace is None:
        parser.error("HTTP needs --clients and --workspace")
    if not options.workspace.is_dir():
        parser.error(f"{options.workspace} is not a directory")
    tls = (options.cert, options.key, options.client_ca)
    if any(tls) and not all(tls):
        parser.error("mutual TLS needs --cert, --key and --client-ca")
    if not any(tls) and options.host not in ("127.0.0.1", "::1", "localhost"):
        parser.error("without mutual TLS it listens on this machine only")
    return options


def serve(mcp: Any, argv: list[str], guard_calls: Callable[[Check], None]) -> None:
    """Run until stopped.

    *guard_calls* installs the workspace check on *mcp*'s own dispatch. It is
    passed in because under ``python -m audit_core.mcp_server`` an import of
    that module here would be a second copy, and the check would guard nothing.
    """
    options = parse(argv)
    clients = Clients(options.clients)
    clients.load()  # a wrong file ends the start here
    key_store: KeyRingStore | None = None
    if options.trusted_keys is not None:
        # Validate eagerly at startup so a broken operator config fails fast.
        TrustedKeyRing.from_file(options.trusted_keys)
        key_store = KeyRingStore(options.trusted_keys)
    workspace = Workspace(options.workspace)
    guard_calls(workspace.check)
    os.chdir(workspace.root)  # what a relative path in a call is relative to
    if options.health_port:
        _health_thread(options.host, options.health_port)
    logger.info("serving /mcp on %s:%d %s, workspace %s", options.host, options.port,
                "with mutual TLS" if options.cert else "without TLS", workspace.root)
    asyncio.run(_serve(application(mcp, clients, workspace, trusted_keys=key_store), options))
