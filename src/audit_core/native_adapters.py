"""Deterministic native, Laplace, Chora, and CPG adapters & receipt builders (BASANOS-101).

All helpers in this module are strictly mechanical and deterministic:
* Zero generative LLM calls.
* Optional external binaries (``laplace-bundle``, ``chora``, ``unk-deaddrop``,
  ``joern``, ``pyghidra``) degrade gracefully with an explicit ``skippedReason``
  when absent, rather than fabricating clean results or raising unhandled errors.
* Receipt builders hash real artifact files and validate output against
  ``schemas/basanos.reproduction-receipt-v1.json`` before returning.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from audit_core.reproduction_receipt import (
    RECEIPT_SCHEMA,
    format_utc_timestamp,
    validate_receipt_schema,
)
from audit_core.runner import run, tool_envelope

CHORA_ECON_SCHEMA = "chora.econ-finding-v1"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_RE = re.compile(r"^0x[0-9a-f]+$")

_OPTIONAL_BINARIES: dict[str, tuple[str, str]] = {
    "laplace-bundle": (
        "laplace-bundle",
        "Laplace PR #301: https://github.com/KrasForge/Laplace",
    ),
    "chora": (
        "chora",
        "Chora v2: https://github.com/KrasForge/Chora",
    ),
    "unk-deaddrop": (
        "unk-deaddrop",
        "UNK_DeadDrop YARA/AST scanner (optional native detonation binary)",
    ),
    "joern": (
        "joern",
        "Joern CPG analyzer: https://joern.io (optional native CPG binary)",
    ),
    "pyghidra": (
        "pyghidra",
        "PyGhidra headless binary slicer (optional native binary analyzer)",
    ),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_canonical_json(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256_bytes(raw)


def _normalize_timestamp(issued_at: str | datetime | None) -> str:
    if issued_at is None:
        return format_utc_timestamp()
    if isinstance(issued_at, datetime):
        return format_utc_timestamp(issued_at)
    return issued_at


def _normalize_hex(value: str | int) -> str:
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"hex address must be non-negative: {value}")
        return hex(value)
    text = value.strip().lower()
    if not _HEX_RE.match(text):
        raise ValueError(f"invalid hex address: {value!r}")
    return text


def _ensure_valid_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    errors = validate_receipt_schema(receipt)
    if errors:
        raise ValueError(f"built invalid reproduction receipt: {errors[0]}")
    return receipt


# ── Chora chora.econ-finding-v1 adapter ──────────────────────────────────────


def parse_chora_econ_finding(
    source: Path | Mapping[str, Any],
    *,
    seed_trace_path: Path | None = None,
) -> dict[str, Any]:
    """Normalize a ``chora.econ-finding-v1`` JSON payload into receipt artifact form."""
    if isinstance(source, Path):
        data = json.loads(source.read_text(encoding="utf-8"))
        default_trace_sha = sha256_file(source)
    else:
        data = dict(source)
        default_trace_sha = sha256_canonical_json(data)

    if not isinstance(data, Mapping):
        raise ValueError("chora.econ-finding-v1 payload must be a JSON object")
    schema = data.get("schema")
    if schema is not None and schema != CHORA_ECON_SCHEMA:
        raise ValueError(f"expected {CHORA_ECON_SCHEMA}, got {schema!r}")

    seed = data.get("seed")
    block = data.get("block")
    bad_debt = data.get("bad_debt", data.get("badDebt"))
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("chora.econ-finding-v1 requires integer 'seed'")
    if isinstance(block, bool) or not isinstance(block, int) or block < 0:
        raise ValueError("chora.econ-finding-v1 requires non-negative integer 'block'")
    if isinstance(bad_debt, bool) or not isinstance(bad_debt, (int, float)):
        raise ValueError("chora.econ-finding-v1 requires numeric 'bad_debt'")

    if seed_trace_path is not None:
        trace_sha = sha256_file(seed_trace_path)
    elif isinstance(data.get("seedTraceSha256"), str) and _SHA256_RE.match(
        str(data["seedTraceSha256"])
    ):
        trace_sha = str(data["seedTraceSha256"])
    elif isinstance(data.get("seed_trace_sha256"), str) and _SHA256_RE.match(
        str(data["seed_trace_sha256"])
    ):
        trace_sha = str(data["seed_trace_sha256"])
    else:
        trace_sha = default_trace_sha

    return {
        "schema": CHORA_ECON_SCHEMA,
        "seedTraceSha256": trace_sha,
        "seed": seed,
        "block": block,
        "badDebt": float(bad_debt),
    }


def run_chora_econ_adapter(
    market_path: Path,
    output_dir: Path,
    *,
    runs: int = 4000,
    skip_tools: bool = False,
) -> dict[str, Any]:
    """Run deterministic ``chora hunt-econ`` sweep, gracefully returning ``skippedReason`` if absent."""
    name, hint = _OPTIONAL_BINARIES["chora"]
    envelope, should_run = tool_envelope("chora", name, skip_tools=skip_tools, install_hint=hint)
    if not market_path.is_file():
        return {
            **envelope,
            "status": "not-run",
            "finding": None,
            "skippedReason": f"market file not found: {market_path}",
        }
    if not should_run:
        return {**envelope, "status": "not-run", "finding": None}

    out = output_dir / "chora-econ"
    out.mkdir(parents=True, exist_ok=True)
    proc = run(
        ["chora", "hunt-econ", str(market_path.resolve()), "--out", str(out.resolve()), "--runs", str(runs)],
        cwd=out,
        timeout=900,
    )
    finding_file = out / "finding.json"
    if proc.returncode != 0 or not finding_file.is_file():
        return {
            **envelope,
            "ran": True,
            "ok": False,
            "status": "failed",
            "finding": None,
            "skippedReason": (proc.stderr or proc.stdout or "chora produced no finding.json").strip()[-400:],
        }
    try:
        parsed = parse_chora_econ_finding(finding_file)
    except (OSError, ValueError) as exc:
        return {
            **envelope,
            "ran": True,
            "ok": False,
            "status": "failed",
            "finding": None,
            "skippedReason": f"invalid chora.econ-finding-v1 output: {exc}",
        }
    return {
        **envelope,
        "ran": True,
        "ok": True,
        "status": "found",
        "finding": parsed,
        "findingPath": str(finding_file),
    }


# ── Laplace bundle adapter ───────────────────────────────────────────────────


def inspect_laplace_bundle_manifest(manifest_path: Path) -> dict[str, Any]:
    """Deterministically parse a ``laplace.bundle-v1`` or ``laplace.fuzz-receipt-v1`` manifest."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError("Laplace manifest must be a JSON object")
    schema = data.get("schema")
    if schema == "laplace.bundle-v1":
        verify = data.get("verify")
        if not isinstance(verify, Mapping):
            raise ValueError("laplace.bundle-v1 manifest has not been cold-boot verified (verify is null)")
        if verify.get("epochs_diverged") != 0:
            raise ValueError("laplace.bundle-v1 replay diverged (epochs_diverged != 0)")
        return {
            "schema": schema,
            "accel": verify["accel"],
            "epochs": verify["epochs"],
            "epochsDiverged": verify["epochs_diverged"],
            "coldBoot": True,
            "manifestSha256": sha256_file(manifest_path),
        }
    if schema == "laplace.fuzz-receipt-v1":
        replay = data.get("replay")
        if not isinstance(replay, Mapping) or replay.get("epochs_diverged") != 0:
            raise ValueError("laplace.fuzz-receipt-v1 replay must have epochs_diverged == 0")
        campaign = data.get("campaign") or {}
        crash = data.get("crash") or {}
        bundle = data.get("bundle") or {}
        return {
            "schema": schema,
            "accel": replay["accel"],
            "epochs": replay["epochs"],
            "epochsDiverged": replay["epochs_diverged"],
            "coldBoot": True,
            "seed": campaign.get("seed"),
            "crashRip": crash.get("rip"),
            "crashAddr": crash.get("addr"),
            "bundleFile": bundle.get("file"),
            "bundleSha256": bundle.get("sha256"),
            "receiptSha256": sha256_file(manifest_path),
        }
    raise ValueError(f"unsupported Laplace manifest schema: {schema!r}")


def verify_laplace_bundle_cli(
    bundle_path: Path,
    *,
    skip_tools: bool = False,
) -> dict[str, Any]:
    """Run ``laplace-bundle verify`` if installed; report ``skippedReason`` cleanly if absent."""
    name, hint = _OPTIONAL_BINARIES["laplace-bundle"]
    envelope, should_run = tool_envelope(
        "laplace-bundle", name, skip_tools=skip_tools, install_hint=hint
    )
    if not bundle_path.is_file():
        return {
            **envelope,
            "status": "not-run",
            "verified": False,
            "skippedReason": f"Laplace bundle not found: {bundle_path}",
        }
    if not should_run:
        return {**envelope, "status": "not-run", "verified": False}

    proc = run(
        ["laplace-bundle", "verify", str(bundle_path.resolve())],
        cwd=bundle_path.parent,
        timeout=600,
    )
    ok = proc.returncode == 0
    return {
        **envelope,
        "ran": True,
        "ok": ok,
        "status": "verified" if ok else "failed",
        "verified": ok,
        "bundleSha256": sha256_file(bundle_path),
        "stdoutSha256": sha256_bytes((proc.stdout or "").encode("utf-8")),
        **({} if ok else {"skippedReason": (proc.stderr or proc.stdout or "laplace-bundle verify failed").strip()[-400:]}),
    }


# ── Native CPG & UNK_DeadDrop adapters ───────────────────────────────────────


def run_deaddrop_scan(
    package_path: Path,
    output_dir: Path,
    *,
    rules_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict[str, Any]:
    """Run ``UNK_DeadDrop`` YARA/AST scanner deterministically, or report ``skippedReason``."""
    name, hint = _OPTIONAL_BINARIES["unk-deaddrop"]
    envelope, should_run = tool_envelope(
        "unk-deaddrop", name, skip_tools=skip_tools, install_hint=hint
    )
    if not package_path.exists():
        return {
            **envelope,
            "status": "not-run",
            "yaraMatches": [],
            "astMatches": [],
            "skippedReason": f"package target not found: {package_path}",
        }
    if not should_run:
        return {**envelope, "status": "not-run", "yaraMatches": [], "astMatches": []}

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "deaddrop-report.json"
    argv = ["unk-deaddrop", "scan", str(package_path.resolve()), "--json", str(report_path.resolve())]
    if rules_dir is not None:
        argv.extend(["--rules", str(rules_dir.resolve())])
    proc = run(argv, cwd=output_dir, timeout=300)
    if proc.returncode != 0 or not report_path.is_file():
        return {
            **envelope,
            "ran": True,
            "ok": False,
            "status": "failed",
            "yaraMatches": [],
            "astMatches": [],
            "skippedReason": (proc.stderr or proc.stdout or "unk-deaddrop produced no report").strip()[-400:],
        }
    data = json.loads(report_path.read_text(encoding="utf-8"))
    yara_matches = [str(m) for m in (data.get("yaraMatches") or data.get("yara_matches") or [])]
    ast_matches = [str(m) for m in (data.get("astMatches") or data.get("ast_matches") or [])]
    return {
        **envelope,
        "ran": True,
        "ok": True,
        "status": "scanned",
        "reportPath": str(report_path),
        "reportSha256": sha256_file(report_path),
        "yaraMatches": yara_matches,
        "astMatches": ast_matches,
    }


def run_joern_cpg_slice(
    target_path: Path,
    output_dir: Path,
    *,
    sink: str | None = None,
    skip_tools: bool = False,
) -> dict[str, Any]:
    """Run deterministic Joern CPG backward slice if installed; else report ``skippedReason``."""
    name, hint = _OPTIONAL_BINARIES["joern"]
    envelope, should_run = tool_envelope("joern", name, skip_tools=skip_tools, install_hint=hint)
    if not target_path.exists():
        return {
            **envelope,
            "status": "not-run",
            "slices": [],
            "skippedReason": f"target path not found: {target_path}",
        }
    if not should_run:
        return {**envelope, "status": "not-run", "slices": []}

    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / "joern-slices.json"
    argv = ["joern-slice", "data-flow", str(target_path.resolve()), "-o", str(out_file.resolve())]
    if sink:
        argv.extend(["--sink", sink])
    proc = run(argv, cwd=output_dir, timeout=600)
    if proc.returncode != 0 or not out_file.is_file():
        return {
            **envelope,
            "ran": True,
            "ok": False,
            "status": "failed",
            "slices": [],
            "skippedReason": (proc.stderr or proc.stdout or "joern produced no slice file").strip()[-400:],
        }
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    slices = parsed if isinstance(parsed, list) else list(parsed.get("slices", []))
    return {
        **envelope,
        "ran": True,
        "ok": True,
        "status": "sliced",
        "slicePath": str(out_file),
        "sliceSha256": sha256_file(out_file),
        "slices": slices,
    }


def run_pyghidra_slice(
    binary_path: Path,
    output_dir: Path,
    *,
    function_name: str | None = None,
    skip_tools: bool = False,
) -> dict[str, Any]:
    """Run deterministic PyGhidra headless slice if installed; else report ``skippedReason``."""
    name, hint = _OPTIONAL_BINARIES["pyghidra"]
    envelope, should_run = tool_envelope(
        "pyghidra", name, skip_tools=skip_tools, install_hint=hint
    )
    if not binary_path.is_file():
        return {
            **envelope,
            "status": "not-run",
            "slices": [],
            "skippedReason": f"binary not found: {binary_path}",
        }
    if not should_run:
        return {**envelope, "status": "not-run", "slices": []}

    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / "pyghidra-slices.json"
    argv = ["pyghidra", "slice", str(binary_path.resolve()), "--out", str(out_file.resolve())]
    if function_name:
        argv.extend(["--function", function_name])
    proc = run(argv, cwd=output_dir, timeout=600)
    if proc.returncode != 0 or not out_file.is_file():
        return {
            **envelope,
            "ran": True,
            "ok": False,
            "status": "failed",
            "slices": [],
            "skippedReason": (proc.stderr or proc.stdout or "pyghidra produced no slice file").strip()[-400:],
        }
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    slices = parsed if isinstance(parsed, list) else list(parsed.get("slices", []))
    return {
        **envelope,
        "ran": True,
        "ok": True,
        "status": "sliced",
        "slicePath": str(out_file),
        "sliceSha256": sha256_file(out_file),
        "slices": slices,
    }


def native_adapter_status(*, skip_tools: bool = False) -> dict[str, dict[str, Any]]:
    """Report availability and ``skippedReason`` for every optional native adapter binary."""
    status: dict[str, dict[str, Any]] = {}
    for key, (binary, hint) in _OPTIONAL_BINARIES.items():
        envelope, _ = tool_envelope(key, binary, skip_tools=skip_tools, install_hint=hint)
        status[key] = envelope
    return status


# ── Deterministic receipt builders (all 3 substrates) ────────────────────────


def build_evm_foundry_receipt(
    *,
    receipt_id: str,
    finding_id: str,
    engagement: str,
    target_digest: str,
    poc_path: Path | str,
    poc_sha256: str | None = None,
    cheatcode_lint_passed: bool,
    cheatcode_violations: Sequence[str] = (),
    counterfactual_passed: bool,
    counterfactual_attack_elided_failed: bool,
    counterfactual_stdout: bytes | str = b"",
    fork_passed: bool,
    fork_block_number: int | None = None,
    fork_chain_id: int | None = None,
    fork_stdout: bytes | str = b"",
    chora_econ_finding: Path | Mapping[str, Any] | None = None,
    chora_seed_trace_path: Path | None = None,
    issued_at: str | datetime | None = None,
) -> dict[str, Any]:
    """Build a schema-valid unsigned ``evm_foundry_poc`` reproduction receipt."""
    if poc_sha256 is None:
        path = Path(poc_path)
        if not path.is_file():
            raise FileNotFoundError(f"Foundry PoC file not found: {path}")
        poc_digest = sha256_file(path)
    else:
        poc_digest = poc_sha256
    poc_path_str = str(poc_path)

    cf_bytes = (
        counterfactual_stdout.encode("utf-8")
        if isinstance(counterfactual_stdout, str)
        else counterfactual_stdout
    )
    fork_bytes = fork_stdout.encode("utf-8") if isinstance(fork_stdout, str) else fork_stdout
    violations = [str(v) for v in cheatcode_violations]
    chora_obj = (
        parse_chora_econ_finding(chora_econ_finding, seed_trace_path=chora_seed_trace_path)
        if chora_econ_finding is not None
        else None
    )
    reproduced = (
        cheatcode_lint_passed
        and not violations
        and counterfactual_passed
        and counterfactual_attack_elided_failed
        and fork_passed
    )
    artifact: dict[str, Any] = {
        "type": "evm_foundry_poc",
        "pocPath": poc_path_str,
        "pocSha256": poc_digest,
        "cheatcodeLint": {
            "passed": cheatcode_lint_passed,
            "violations": violations,
        },
        "counterfactual": {
            "status": "pass" if counterfactual_passed else "fail",
            "attackElidedFailed": counterfactual_attack_elided_failed,
            "stdoutSha256": sha256_bytes(cf_bytes),
        },
        "fork": {
            "status": "pass" if fork_passed else "fail",
            "blockNumber": fork_block_number,
            "chainId": fork_chain_id,
            "stdoutSha256": sha256_bytes(fork_bytes),
        },
    }
    if chora_obj is not None:
        artifact["choraEconFinding"] = chora_obj

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "receiptId": receipt_id,
        "findingId": finding_id,
        "engagement": engagement,
        "substrate": "evm_foundry_poc",
        "verdict": "reproduced" if reproduced else "not_reproduced",
        "issuedAt": _normalize_timestamp(issued_at),
        "targetDigest": target_digest,
        "artifact": artifact,
    }
    return _ensure_valid_receipt(receipt)


def build_laplace_bundle_receipt(
    *,
    receipt_id: str,
    finding_id: str,
    engagement: str,
    target_digest: str,
    bundle_path: Path | str,
    bundle_sha256: str | None = None,
    accel: str,
    epochs: int,
    watch_last_write_address: str | int,
    watch_last_write_rip: str | int,
    watch_last_write_symbol: str | None,
    watch_last_write_epoch: int,
    watch_last_write_step: int,
    seed: int,
    seed_receipt_sha256: str | None = None,
    seed_receipt_path: Path | None = None,
    seed_receipt_schema: str = "laplace.fuzz-receipt-v1",
    verdict: str = "reproduced",
    issued_at: str | datetime | None = None,
) -> dict[str, Any]:
    """Build a schema-valid unsigned ``laplace_bundle`` reproduction receipt."""
    if bundle_sha256 is None:
        path = Path(bundle_path)
        if not path.is_file():
            raise FileNotFoundError(f"Laplace bundle not found: {path}")
        b_digest = sha256_file(path)
    else:
        b_digest = bundle_sha256

    if seed_receipt_sha256 is None:
        if seed_receipt_path is None or not seed_receipt_path.is_file():
            raise ValueError("either seed_receipt_sha256 or an existing seed_receipt_path is required")
        sr_digest = sha256_file(seed_receipt_path)
    else:
        sr_digest = seed_receipt_sha256

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "receiptId": receipt_id,
        "findingId": finding_id,
        "engagement": engagement,
        "substrate": "laplace_bundle",
        "verdict": verdict,
        "issuedAt": _normalize_timestamp(issued_at),
        "targetDigest": target_digest,
        "artifact": {
            "type": "laplace_bundle",
            "bundlePath": str(bundle_path),
            "bundleSha256": b_digest,
            "replay": {
                "accel": accel,
                "epochs": epochs,
                "epochsDiverged": 0,
                "coldBoot": True,
            },
            "watchLastWrite": {
                "address": _normalize_hex(watch_last_write_address),
                "rip": _normalize_hex(watch_last_write_rip),
                "symbol": watch_last_write_symbol,
                "epoch": watch_last_write_epoch,
                "step": watch_last_write_step,
            },
            "laplaceCheckSeedReceipt": {
                "schema": seed_receipt_schema,
                "seed": seed,
                "receiptSha256": sr_digest,
            },
        },
    }
    return _ensure_valid_receipt(receipt)


def build_package_detonation_receipt(
    *,
    receipt_id: str,
    finding_id: str,
    engagement: str,
    target_digest: str,
    package_name: str,
    package_version: str,
    package_sha256: str | None = None,
    package_path: Path | None = None,
    deaddrop_report_sha256: str | None = None,
    deaddrop_report_path: Path | None = None,
    yara_matches: Sequence[str] = (),
    ast_matches: Sequence[str] = (),
    laplace_bundle_sha256: str,
    syscall_log_sha256: str,
    memory_dump_sha256: str,
    suspicious_syscalls: Sequence[str] = (),
    verdict: str | None = None,
    issued_at: str | datetime | None = None,
) -> dict[str, Any]:
    """Build a schema-valid unsigned ``package_detonation`` reproduction receipt."""
    if package_sha256 is None:
        if package_path is None or not package_path.is_file():
            raise ValueError("either package_sha256 or an existing package_path is required")
        pkg_digest = sha256_file(package_path)
    else:
        pkg_digest = package_sha256

    if deaddrop_report_sha256 is None:
        if deaddrop_report_path is None or not deaddrop_report_path.is_file():
            raise ValueError(
                "either deaddrop_report_sha256 or an existing deaddrop_report_path is required"
            )
        dd_digest = sha256_file(deaddrop_report_path)
    else:
        dd_digest = deaddrop_report_sha256

    yara_list = [str(m) for m in yara_matches]
    ast_list = [str(m) for m in ast_matches]
    computed_verdict = verdict or ("reproduced" if (yara_list or ast_list) else "not_reproduced")

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "receiptId": receipt_id,
        "findingId": finding_id,
        "engagement": engagement,
        "substrate": "package_detonation",
        "verdict": computed_verdict,
        "issuedAt": _normalize_timestamp(issued_at),
        "targetDigest": target_digest,
        "artifact": {
            "type": "package_detonation",
            "packageName": package_name,
            "packageVersion": package_version,
            "packageSha256": pkg_digest,
            "deadDropReport": {
                "scanner": "UNK_DeadDrop",
                "reportSha256": dd_digest,
                "yaraMatches": yara_list,
                "astMatches": ast_list,
            },
            "laplaceCapture": {
                "bundleSha256": laplace_bundle_sha256,
                "syscallLogSha256": syscall_log_sha256,
                "memoryDumpSha256": memory_dump_sha256,
                "suspiciousSyscalls": [str(s) for s in suspicious_syscalls],
            },
        },
    }
    return _ensure_valid_receipt(receipt)
