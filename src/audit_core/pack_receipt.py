"""Execution receipts: the only way a pack finding becomes a validated bug.

A pack's ``findings.json`` is static-detector output. ``pack_bridge`` used to
fold it straight into ``p6/validated-findings.json``, so a regex hit on a Solana
program entered severity, the report and the disclosure package with the same
standing as a demonstrated exploit, while an EVM finding needed a green PoC to
get there (AUDIT-201 / AUDIT-INV-01).

A receipt binds one finding to one PoC run:

* the **finding**, by id *and* by content fingerprint. Ids carry a positional
  index, so a detector change can move ``solana-003`` onto another bug, and an
  id-only receipt would then certify a finding nobody demonstrated;
* the **PoC source**, by sha256, so editing the test after the run voids it;
* the **captured output**, by sha256. :func:`verify_receipt` re-reads that log
  and re-derives the verdict with the pack's own patterns rather than trusting
  the ``passed`` field it finds written down.

A receipt is evidence, not a signature: someone who can write the output tree
can fabricate the log too. ``pack-verify`` re-executes, which is the check to
run when the tree itself is not trusted.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.pack_api import PocRunner, get_pack

RECEIPT_SCHEMA = "audit-core.pack-receipt.v1"
RECEIPT_DIRNAME = "receipts"

_REQUIRED = (
    "schema", "pack", "findingId", "findingFingerprint", "runner", "test",
    "returncode", "pocFile", "pocSha256", "logFile", "logSha256",
)
_TEST_NAME_RE = re.compile(r"^[A-Za-z_][\w:.\-/ ]*$")


def finding_fingerprint(raw: dict) -> str:
    """Content identity of a flat pack finding, independent of its position."""
    parts = [str(raw.get(k) or "") for k in
             ("detector", "category", "file", "line", "instruction", "message")]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def judge_output(runner: PocRunner, test: str, returncode: int, output: str) -> str:
    """``""`` when *output* shows *test* executed and passed, else why not. Pure."""
    if returncode != 0:
        return f"the runner exited {returncode}, so the PoC did not reproduce"
    name = re.escape(test)
    if not re.search(runner.executed.replace("{test}", name), output, re.MULTILINE):
        return f"the output does not show '{test}' executing; nothing was demonstrated"
    if not re.search(runner.passed.replace("{test}", name), output, re.MULTILINE):
        return f"the output does not show '{test}' passing"
    return ""


def _runner_for(pack: str, kind: str, program: Path) -> PocRunner | None:
    for runner in get_pack(pack).runners:
        if runner.kind != kind:
            continue
        if runner.when is None:
            return runner
        name, pattern = runner.when
        try:
            text = (program / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(pattern, text):
            return runner
    return None


def run_poc(
    pack: str, program: Path, finding: dict, *, finding_id: str, test: str,
    poc: Path, output_dir: Path, kind: str = "dynamic", timeout: int = 900,
) -> dict:
    """Execute one named PoC through *pack*'s runner; write a receipt if it passed.

    Returns ``{"ok", "reason", "receipt"}``. A failing run writes no receipt, so
    there is nothing on disk to mistake for one.
    """
    from audit_core.runner import run

    if not _TEST_NAME_RE.match(test):
        return {"ok": False, "reason": f"invalid test name {test!r}", "receipt": ""}
    program, poc = program.resolve(), poc.resolve()
    runner = _runner_for(pack, kind, program)
    if runner is None:
        return {"ok": False, "receipt": "",
                "reason": f"the '{pack}' pack has no '{kind}' PoC runner for this program"}
    if not poc.is_file():
        return {"ok": False, "reason": f"PoC file not found: {poc}", "receipt": ""}
    if not poc.is_relative_to(program):
        # The runner only sees the program tree, so a PoC outside it is not what
        # was executed, whatever its name.
        return {"ok": False, "receipt": "",
                "reason": f"the PoC must live inside the program tree {program}"}

    argv = [a.replace("{test}", test) for a in runner.argv]
    digest = _sha256(poc)
    proc = run(argv, cwd=program, timeout=timeout)
    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    reason = judge_output(runner, test, proc.returncode, output)
    if not reason and _sha256(poc) != digest:
        reason = "the PoC file changed while it was running"
    if reason:
        return {"ok": False, "reason": reason, "receipt": ""}

    directory = output_dir / get_pack(pack).out_dir / RECEIPT_DIRNAME
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", finding_id)
    log = directory / f"{slug}.log"
    atomic_write_text(log, output)
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "pack": pack,
        "findingId": finding_id,
        "findingFingerprint": finding_fingerprint(finding),
        "runner": f"{pack}-{kind}",
        "kind": kind,
        "test": test,
        "argv": argv,
        "returncode": proc.returncode,
        "pocFile": str(poc.relative_to(program)),
        "pocSha256": digest,
        "logFile": log.name,
        "logSha256": _sha256(log),
    }
    path = directory / f"{slug}.json"
    atomic_write_text(path, json.dumps(receipt, indent=2) + "\n")
    return {"ok": True, "reason": "", "receipt": str(path)}


def load_receipts(output_dir: Path, pack: str) -> dict[str, tuple[dict, Path]]:
    """``{findingId: (receipt, path)}`` for *pack*. Unreadable files are skipped,
    which leaves their finding a candidate."""
    out: dict[str, tuple[dict, Path]] = {}
    directory = output_dir / pack / RECEIPT_DIRNAME
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("findingId"):
            out[str(data["findingId"])] = (data, path)
    return out


def verify_receipt(
    receipt: dict, path: Path, finding: dict, *, pack: str, finding_id: str,
    program: Path,
) -> str:
    """``""`` when *receipt* proves *finding*, else the reason it does not."""
    missing = [k for k in _REQUIRED if receipt.get(k) in ("", None)]
    if missing:
        return f"receipt is missing {', '.join(missing)}"
    if receipt["schema"] != RECEIPT_SCHEMA:
        return f"unsupported receipt schema {receipt['schema']!r}"
    if receipt["pack"] != pack or receipt["findingId"] != finding_id:
        return "receipt names another finding"
    if receipt["findingFingerprint"] != finding_fingerprint(finding):
        return "the finding changed since the receipt was issued"
    kind = str(receipt["runner"]).removeprefix(f"{pack}-")
    try:
        runner = _runner_for(pack, kind, program)
    except ImportError as exc:
        return str(exc)
    if runner is None:
        return f"'{receipt['runner']}' is not a PoC runner of this pack"

    program = program.resolve()
    poc = (program / str(receipt["pocFile"])).resolve()
    log = path.parent / Path(str(receipt["logFile"])).name
    if not poc.is_relative_to(program) or not poc.is_file():
        return f"the PoC file {receipt['pocFile']} is not in the program tree"
    if _sha256(poc) != receipt["pocSha256"]:
        return "the PoC file changed since it was run"
    if not log.is_file() or _sha256(log) != receipt["logSha256"]:
        return "the captured run output is missing or was modified"
    code = receipt["returncode"]
    if isinstance(code, bool) or not isinstance(code, int):
        return "receipt returncode is not an integer"
    return judge_output(
        runner, str(receipt["test"]), code,
        log.read_text(encoding="utf-8", errors="replace"))
