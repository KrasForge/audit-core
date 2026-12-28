"""The checks behind ``verify_netcup_basanos_e2e.sh`` (BAS-FIX-05).

Each check raises :class:`Failed` with what it saw. The first failure ends the run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from audit_core import logos_client, tools_report
from audit_core.logic import souffle_aot
from audit_core.logic.mitigation import minimal_cut_set
from audit_core.negative_receipts import (
    NEGATIVE_RECEIPT_SCHEMA,
    PASS_NON_TARPIT,
    TARPIT_STATUS_CODES,
    validate_negative_receipt,
)
from audit_core.substrates.p5_dynamic import (
    apply_assumption_challenges,
    prepare_assumption_challenges,
)

HERE = Path(__file__).resolve().parent
#: What an MCP client waits for one answer.
RPC_LIMIT = 180

FINDINGS = {
    "VAMPI-001": ("Weak JWT signing key", "config.py", 13),
    "VAMPI-002": ("Unauthenticated /createdb resets the database", "api_views/main.py", 6),
    "VAMPI-003": ("Unauthenticated /_debug lists passwords", "api_views/users.py", 25),
    "VAMPI-004": ("SQL injection in get_user", "models/user_model.py", 72),
    "VAMPI-007": ("Mass assignment of admin at registration", "api_views/users.py", 60),
    "VAMPI-009": ("Any user reads any book", "api_views/books.py", 45),
}
FIXED = ("VAMPI-004", "VAMPI-007", "VAMPI-009")
STILL_OPEN = ("VAMPI-001", "VAMPI-002", "VAMPI-003")


class Failed(RuntimeError):
    pass


def check(ok: bool, what: str, seen: object = "") -> None:
    print(f"{'ok  ' if ok else 'FAIL'} {what}" + ("" if ok else f": {seen}"), flush=True)
    if not ok:
        raise Failed(what)


def cli(*args: object, timeout: int = 1200) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "audit_core.cli", *map(str, args)],
        capture_output=True, text=True, timeout=timeout,
        # Single steps on throwaway output, so the phase order does not apply. What
        # they write is stamped as diagnostic.
        env={**os.environ, "AUDIT_CORE_DIAGNOSTIC": "1"})


# ── 1. tools ────────────────────────────────────────────────────────────────


def preflight(work: Path, *, strict: bool) -> None:
    if strict:
        gaps = tools_report.strict_toolchain_gaps()
        check(not gaps, "strict toolchain: souffle and logos", gaps)
        problems = {k: v for k, v in souffle_aot.precompile().items() if v}
        check(souffle_aot.engine() == souffle_aot.AOT, "souffle_aot", problems)
        # Not the health check: a stub answers that too. One problem, really solved.
        try:
            cut: object = minimal_cut_set([{"a", "b"}, {"b", "c"}]).mitigations
        except logos_client.LogosUnavailable as exc:
            cut = str(exc)
        check(cut == {"b"}, "logos_reachable, and it solves a problem", cut)
    else:
        print(f"note souffle engine here: {souffle_aot.engine()}; "
              f"logos available: {logos_client.available()}")

    from audit_core.runner import run

    check("XDG_RUNTIME_DIR" not in os.environ, "this unit starts without XDG_RUNTIME_DIR")
    done = run(["/bin/sh", "-c", 'touch "$XDG_RUNTIME_DIR/probe"'], cwd=work)
    check(done.returncode == 0, "xdg_runtime_dir_writable", done.stderr)

    canary, marker = work / "canary", work / "canary-ran"
    canary.mkdir()
    (canary / "setup.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\nfrom setuptools import setup\nsetup(name='c')\n")
    (canary / "requirements.txt").write_text("requests==2.31.0\n")
    for command in ("scope-recon", "sbom", "environment-setup"):
        done = cli(command, canary, "--output-dir", work / "canary-out")
        check(done.returncode == 0, f"{command} on the canary", done.stderr[-400:])
    check(not marker.exists(), "artexpot_setup_py_canary is inert", "setup.py was executed")


# ── 2. VAmPI ────────────────────────────────────────────────────────────────


def attack_vampi(work: Path, source: Path, python: Path, vulnerable: int) -> dict:
    """Attack a private copy of VAmPI in a cell without a network."""
    copy = work / f"vampi-{vulnerable}"
    shutil.copytree(source, copy, ignore=shutil.ignore_patterns(".git", "*.db"))
    argv = ["bwrap", "--die-with-parent", "--new-session", "--unshare-all",
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
            "--tmpfs", "/run", "--bind", str(copy), str(copy),
            "--ro-bind", str(HERE), str(HERE),
            # A venv may lie below what was just hidden.
            "--ro-bind", str(python.parent.parent), str(python.parent.parent), "--clearenv",
            "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            str(python), str(HERE / "vampi_cell.py"), str(copy), str(vulnerable)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    _, found, answer = done.stdout.rpartition("\n@@")
    check(done.returncode == 0 and bool(found), f"VAmPI (vulnerable={vulnerable}) ran in its cell",
          done.stderr[-800:])
    seen = json.loads(answer)
    check(seen["interfaces"] == ["lo"], "the cell has no network", seen["interfaces"])
    return seen


def negative_receipt(finding: str, seen: dict) -> dict:
    title, file, line = FINDINGS[finding]
    tarpit = {seen["baseline"], seen["adversarial"]} & TARPIT_STATUS_CODES
    body = {
        "schema": NEGATIVE_RECEIPT_SCHEMA,
        "subject_anchor_id": f"{file}:{line}",
        "hypothesis_class": title,
        "discharge_kind": "dynamic_challenge_falsified",
        "evidence": {"finding_id": finding, "harness_run": {
            "target_handler_lines_hit": seen["lines_hit"],
            "baseline_status_code": seen["baseline"],
            "adversarial_status_code": seen["adversarial"],
            "decoy_anomaly_check": "TARPIT" if tarpit else PASS_NON_TARPIT,
            "exit_code": 0}},
        "recorded_at_utc": datetime.now(UTC).isoformat(),
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return {"receipt_id": f"sha256:{digest}", **body}


def is_open(finding: str, seen: dict) -> bool:
    row = seen[finding]
    return row["open"] if "open" in row else row["adversarial"] == row["baseline"] == 200


def findings_document(seen: dict) -> dict:
    return {"findings": [
        {"id": fid, "title": title, "severity": "critical", "file": file, "line": line,
         "status": "open" if is_open(fid, seen) else "fixed"}
        for fid, (title, file, line) in FINDINGS.items()]}


def vampi(work: Path, source: Path, python: Path) -> None:
    out = work / "vampi-out"
    before = attack_vampi(work, source, python, 1)
    check(all(is_open(f, before) for f in FINDINGS), "p5: all six findings reproduce",
          {f: before[f] for f in FINDINGS if not is_open(f, before)})

    [task] = prepare_assumption_challenges(out, assumptions=[{
        "assumptionId": "SA-BOOK-OWNER", "site": "api_views/books.py:45", "lane": "authz",
        "assumed_predicate": "token_validator checks book owner",
        "purported_enforcer": "token_validator"}])["tasks"]
    book = before["VAMPI-009"]
    apply_assumption_challenges(out, outcomes=[{
        "challengeId": task["challengeId"], "falsified": is_open("VAMPI-009", before),
        "reason": f"owner got {book['baseline']}, another user got {book['adversarial']}: "
                  f"{book['body']}"}])
    candidates = json.loads(
        (out / "p6_exploit_development" / "exploit-candidates.json").read_text())
    check("SA-BOOK-OWNER" in json.dumps(candidates),
          "p5: the owner assumption is falsified and promoted to p6", candidates)

    after = attack_vampi(work, source, python, 0)
    receipts = work / "receipts"
    receipts.mkdir()
    for finding in FIXED:
        receipt = negative_receipt(finding, after[finding])
        (receipts / f"{finding}.json").write_text(json.dumps(receipt, indent=2))
        verdict = validate_negative_receipt(receipt)
        check(not is_open(finding, after) and verdict.valid,
              f"p9: {finding} is discharged by a {NEGATIVE_RECEIPT_SCHEMA}",
              (after[finding], verdict))
        # The same receipt built from the vulnerable run must not pass.
        check(not validate_negative_receipt(negative_receipt(finding, before[finding])).valid,
              f"p9: {finding} has no receipt while it is open")

    baseline, current = work / "baseline.json", work / "current.json"
    baseline.write_text(json.dumps(findings_document(before)))
    current.write_text(json.dumps(findings_document(after)))
    done = cli("reaudit-delta", source, "--baseline", baseline, "--current", current,
               "--output-dir", out)
    check(done.returncode == 0, "p9: reaudit-delta", done.stderr[-400:])
    [path] = out.rglob("reaudit-delta.json")
    delta = json.loads(path.read_text())
    delta = delta.get("findingsDelta") or delta.get("delta") or delta
    check(sorted(delta["newlyFixed"]) == sorted(FIXED), "p9: exactly three are newly fixed", delta)
    check(sorted(delta["stillOpen"]) == sorted(STILL_OPEN),
          "p9: 001, 002 and 003 remain OPEN_CRITICAL", delta)


# ── 3. DVD v4 ───────────────────────────────────────────────────────────────


def dvd(work: Path, source: Path) -> None:
    repo, out = work / "dvd", work / "dvd-out"
    shutil.copytree(source, repo, symlinks=True)
    for command in ("scope-recon", "environment-setup", "standard-static-analyzers"):
        begun = time.monotonic()
        done = cli(command, repo, "--output-dir", out)
        took = time.monotonic() - begun
        check(done.returncode == 0, f"dvd: {command} ({took:.0f} s)", done.stderr[-800:])
    check((out / "p1_fingerprinting" / "environment.json").is_file(), "dvd: environment.json")
    check(took < RPC_LIMIT, f"dvd: the analyzers finish within {RPC_LIMIT} s", f"{took:.0f} s")
    rows = {r["tool"]: r for r in json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())["runs"]}
    for tool in ("slither", "aderyn"):
        check(bool(rows.get(tool, {}).get("findings")), f"dvd: {tool} has findings",
              rows.get(tool, {}).get("error"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("netcup", "local"), required=True)
    for name in ("--work", "--vampi", "--vampi-python", "--dvd"):
        parser.add_argument(name, type=Path, required=True)
    opts = parser.parse_args()
    try:
        preflight(opts.work, strict=opts.mode == "netcup")
        vampi(opts.work, opts.vampi.resolve(), opts.vampi_python.absolute())
        dvd(opts.work, opts.dvd.resolve())
    except Failed as exc:
        print(f"VERIFICATION FAILED at: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
