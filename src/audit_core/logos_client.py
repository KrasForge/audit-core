"""The client for Logos, which solves what is not about smart contracts (AUDIT-210).

audit-core states a problem in one of the Logos contracts and reads the receipt.
It has no solver of its own for these. Logos is part of the same system and is
installed with audit-core, so its absence is a broken installation, which
``runner-doctor`` reports; a caller then gets :class:`LogosUnavailable` and
records its text as ``skippedReason``, never an empty answer.

It is called as a command and not imported. The two then share documents and
receipts and no Python environment, the answer has a time limit, and audit-core,
which is public, installs and tests without access to Logos, which is not.

A host that already runs Logos as a service names it in ``LOGOS_ENDPOINT``, with the
token in ``LOGOS_TOKEN``, and is asked first. That it answers ``/health`` is not enough:
a health check says a port is open, not that anything behind it can solve. So the
service counts only once it lists the tools this client needs, and otherwise the
command is used. (BAS-FIX-01)

A receipt is only used when its digests show that it is unchanged and that it
answers this very document. That catches a mixed-up or truncated answer. It is
not a signature.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.artifact_io import write_text
from audit_core.runner import result_skip_reason, run, which

BINARY = "logos"
DATALOG = "logos.datalog-check-v1"
MODEL = "logos.model-v1"
OPT = "logos.opt-problem-v1"
RECEIPT = "logos.receipt-v1"

PASSING = frozenset({"PROVEN_UNBOUNDED", "VERIFIED_BOUNDED"})
REFUTED = "REFUTED"

ENDPOINT_VAR = "LOGOS_ENDPOINT"
TOKEN_VAR = "LOGOS_TOKEN"
#: The tool of the service that takes each contract, and the name of its argument.
_REMOTE = {
    MODEL: ("run_model_check", "model"),
    OPT: ("solve_cutset_or_frontier", "problem"),
    DATALOG: ("verify_datalog_equivalence", "check"),
}

INSTALL = "uv tool install git+https://github.com/KrasForge/Logos"


class LogosUnavailable(RuntimeError):
    """Logos is absent or gave no usable answer. The text says which."""


def command() -> str:
    """``logos`` on ``PATH``, or the one installed next to this interpreter.

    An MCP host starts the server by its full path, without activating the
    environment, so ``PATH`` alone misses a Logos that is there.
    """
    if which(BINARY):
        return BINARY
    beside = Path(sys.executable).parent / BINARY
    return str(beside) if os.access(beside, os.X_OK) else ""


@dataclass(frozen=True, slots=True)
class Endpoint:
    """What was found at ``LOGOS_ENDPOINT``."""

    url: str = ""
    healthy: bool = False
    solves: bool = False
    #: Why it does not solve.
    reason: str = ""


def _rpc(url: str, method: str, params: dict, timeout: float) -> dict:
    """One JSON-RPC call. The service keeps no sessions, so there is no handshake."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                      allow_nan=False).encode()
    request = urllib.request.Request(f"{url}/mcp", data=body, headers={
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {os.environ.get(TOKEN_VAR, '').strip()}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            found = json.loads(answer.read())
    except (OSError, ValueError) as exc:
        raise LogosUnavailable(f"the Logos service gave no answer: {exc}") from None
    if not isinstance(found, dict) or not isinstance(found.get("result"), dict):
        error = found.get("error") if isinstance(found, dict) else None
        raise LogosUnavailable(f"the Logos service refused {method}: {error}")
    return found["result"]


def endpoint() -> Endpoint:
    """Ask ``LOGOS_ENDPOINT`` whether it is up, and whether it can solve."""
    url = os.environ.get(ENDPOINT_VAR, "").strip().rstrip("/")
    if not url:
        return Endpoint(reason=f"{ENDPOINT_VAR} is not set")
    if not url.startswith(("http://", "https://")):
        return Endpoint(url, reason=f"{ENDPOINT_VAR} is not an http(s) address")
    try:
        with urllib.request.urlopen(f"{url}/health", timeout=3):
            pass
    except (OSError, ValueError) as exc:  # 503 when a pinned solver is missing
        return Endpoint(url, reason=f"/health failed: {exc}")
    if not os.environ.get(TOKEN_VAR, "").strip():
        return Endpoint(url, healthy=True, reason=f"{TOKEN_VAR} is not set")
    try:
        tools = {t.get("name") for t in _rpc(url, "tools/list", {}, 5).get("tools") or []}
    except LogosUnavailable as exc:
        return Endpoint(url, healthy=True, reason=str(exc))
    missing = sorted({name for name, _ in _REMOTE.values()} - tools)
    if missing:
        return Endpoint(url, healthy=True, reason=f"it does not offer {', '.join(missing)}")
    return Endpoint(url, healthy=True, solves=True)


def available() -> bool:
    return endpoint().solves or bool(command())


def _digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _accept(receipt: Any, document: dict) -> dict:
    if not isinstance(receipt, dict) or receipt.get("contract") != RECEIPT:
        raise LogosUnavailable(f"Logos did not answer with a {RECEIPT}")
    body = {k: v for k, v in receipt.items() if k != "receipt_id"}
    if receipt.get("receipt_id") != _digest(body):
        raise LogosUnavailable("the Logos receipt was changed after it was issued")
    if (receipt.get("subject") or {}).get("digest") != _digest(
            {"content": document, "files": {}}):
        raise LogosUnavailable("the Logos receipt is about a different problem")
    return receipt


def _ask_service(url: str, document: dict, timeout: int) -> dict:
    contract = str(document.get("contract"))
    if contract not in _REMOTE:
        raise LogosUnavailable(f"the Logos service takes no {contract}")
    tool, argument = _REMOTE[contract]

    def call(name: str, arguments: dict) -> dict:
        result = _rpc(url, "tools/call", {"name": name, "arguments": arguments}, timeout + 10)
        text = "".join(c.get("text", "") for c in result.get("content") or []
                       if isinstance(c, dict))
        if result.get("isError"):
            raise LogosUnavailable(f"the Logos service refused {name}: {text[:300]}")
        try:
            found = json.loads(text)
        except ValueError:
            raise LogosUnavailable(f"the Logos service answered {name} without JSON") from None
        if not isinstance(found, dict):
            raise LogosUnavailable(f"the Logos service answered {name} without a receipt")
        return found

    receipt = call(tool, {argument: document, "seconds": max(1, min(timeout, 300))})
    if receipt.get("spilled"):
        # A long receipt comes as a summary, and in pages on request.
        pages: list[str] = []
        offset: int | None = 0
        while offset is not None:
            page = call("read_result", {"digest": receipt["spilled"], "offset": offset})
            pages.append(page["text"])
            offset = page["next"]
        receipt = json.loads("".join(pages))
    return receipt


def ask(documents: Sequence[dict], *, timeout: int = 120) -> list[dict]:
    """One receipt per document, in their order, from one run of Logos."""
    if not documents:
        return []
    service = endpoint()
    if service.solves:
        try:
            return [_accept(_ask_service(service.url, d, timeout), d) for d in documents]
        except LogosUnavailable:
            if not command():
                raise
    if not command():
        raise LogosUnavailable(
            f"logos is not installed ({INSTALL})"
            + (f", and the service at {service.url} cannot solve: {service.reason}"
               if service.url else ""))
    with tempfile.TemporaryDirectory(prefix="audit-core-logos-") as tmp:
        files = []
        for n, document in enumerate(documents):
            path = Path(tmp) / f"{n}.json"
            write_text(path, json.dumps(document, allow_nan=False))
            files.append(str(path))
        proc = run([command(), "check", "--json", "--backend", "logos", *files],
                   cwd=Path(tmp), timeout=timeout)
    # The exit code repeats the verdict (1 refuted, 3 unknown), so only the
    # output says whether Logos answered.
    try:
        answer = json.loads(proc.stdout)
    except ValueError:
        why = result_skip_reason(proc) or (proc.stderr or "").strip()[-300:] or "no output"
        raise LogosUnavailable(f"logos gave no receipt: {why}") from None
    receipts = answer if isinstance(answer, list) else [answer]
    if len(receipts) != len(documents):
        raise LogosUnavailable(
            f"logos gave {len(receipts)} receipt(s) for {len(documents)} problem(s)")
    return [_accept(r, d) for r, d in zip(receipts, documents, strict=True)]


def error_text(receipt: dict) -> str:
    error = receipt.get("error")
    return f"{error['code']}: {error['message']}" if isinstance(error, dict) else ""


def solve_opt(problem: dict) -> dict:
    """The ``result`` of an optimisation problem.

    A greedy cut set comes back as unknown *with* a result, which is an answer.
    Without a result there is none.
    """
    [receipt] = ask([{"contract": OPT, **problem}])
    result = receipt.get("result")
    if not isinstance(result, dict):
        raise LogosUnavailable(f"logos found no answer: {error_text(receipt) or receipt['status']}")
    return result
