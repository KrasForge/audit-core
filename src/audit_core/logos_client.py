"""The client for Logos, which solves what is not about smart contracts (AUDIT-210).

audit-core states a problem in one of the Logos contracts and reads the receipt.
It has no solver of its own for these. Logos is part of the same system and is
installed with audit-core, so its absence is a broken installation, which
``runner-doctor`` reports; a caller then gets :class:`LogosUnavailable` and
records its text as ``skippedReason``, never an empty answer.

It is called as a command and not imported. The two then share documents and
receipts and no Python environment, the answer has a time limit, and audit-core,
which is public, installs and tests without access to Logos, which is not.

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
from collections.abc import Sequence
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

INSTALL = "uv tool install git+https://github.com/KrasForge/Logos"


class LogosUnavailable(RuntimeError):
    """Logos is absent or gave no usable answer. The text says which."""


def _command() -> str:
    """``logos`` on ``PATH``, or the one installed next to this interpreter.

    An MCP host starts the server by its full path, without activating the
    environment, so ``PATH`` alone misses a Logos that is there.
    """
    if which(BINARY):
        return BINARY
    beside = Path(sys.executable).parent / BINARY
    return str(beside) if os.access(beside, os.X_OK) else ""


def available() -> bool:
    return bool(_command())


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


def ask(documents: Sequence[dict], *, timeout: int = 120) -> list[dict]:
    """One receipt per document, in their order, from one run of Logos."""
    if not documents:
        return []
    if not available():
        raise LogosUnavailable(f"logos is not installed ({INSTALL})")
    with tempfile.TemporaryDirectory(prefix="audit-core-logos-") as tmp:
        files = []
        for n, document in enumerate(documents):
            path = Path(tmp) / f"{n}.json"
            write_text(path, json.dumps(document, allow_nan=False))
            files.append(str(path))
        proc = run([_command(), "check", "--json", "--backend", "logos", *files],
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
