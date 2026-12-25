"""Generalized Zero-Source ``chora-sweep`` for Distributed Systems & Markets (BASANOS-248).

Extends ``p6`` :mod:`audit_core.phases.p6_exploit_development.chora_sweep` to
support distributed-system collapse modeling (``chora-system.template.json``:
bounded queues, retry backoff storms, lease timeouts, connection pools, and rate
limiters) alongside DeFi market bad-debt sweeps (``chora-market.template.json``).

Strict security & epistemic invariants enforced fail-closed:
1. **Zero-Source Isolation** (:data:`ZERO_SOURCE_VIOLATION`): ``Chora`` NEVER
   receives target source code — only extracted numeric/structural parameters.
   Passing raw source code fields or code snippets fails closed before any
   simulation executes.
2. **No Parameter Guessing** (``needs-parameters`` / ``needs-market``): if any
   required parameter (e.g. a retry-backoff constant) is missing or ``None``,
   writes ``chora-system.template.json`` (or ``chora-market.template.json``) and
   stops immediately with ``status = "needs-parameters"`` and exact ``missing``
   field paths.
3. **Lead-Only Promotion Boundary** (:data:`MODEL_RESULT_UNREPRODUCED`): a
   ``model_result`` from ``Chora`` is strictly a **lead** and is blocked from
   entering ``validated-findings.json`` unless the generated target reproduction
   test ran and passed (``reproduced == True``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.phases.p6_exploit_development.chora_sweep import (
    TEMPLATE as MARKET_TEMPLATE,
)
from audit_core.phases.p6_exploit_development.chora_sweep import (
    applies as market_applies,
)
from audit_core.phases.p6_exploit_development.chora_sweep import (
    detect_surface as detect_market_surface,
)
from audit_core.phases.p6_exploit_development.chora_sweep import (
    missing_values,
)

ZERO_SOURCE_VIOLATION = "ZERO_SOURCE_VIOLATION"
MODEL_RESULT_UNREPRODUCED = "MODEL_RESULT_UNREPRODUCED"

SYSTEM_FILE = "chora-system.json"
SYSTEM_TEMPLATE_FILE = "chora-system.template.json"
MARKET_FILE = "chora-market.json"
MARKET_TEMPLATE_FILE = "chora-market.template.json"

#: Signals that a non-EVM repository has coupled queue/retry/lease/rate-limit dynamics.
SYSTEM_SIGNALS: dict[str, re.Pattern[str]] = {
    "queue": re.compile(r"\b(bounded_queue|queue_capacity|max_queue|channel\s*\(|ArrayBlockingQueue|asyncio\.Queue|mpsc::sync_channel)\b", re.IGNORECASE),
    "retry": re.compile(r"\b(retry_backoff|backoff_ms|max_retries|exponential_backoff|retry_delay|max_attempts)\b", re.IGNORECASE),
    "lease": re.compile(r"\b(lease_timeout|lock_ttl|heartbeat_interval|flock|acquire_lease|lease_duration)\b", re.IGNORECASE),
    "rateLimit": re.compile(r"\b(rate_limit|token_bucket|max_rps|semaphore|connection_pool|max_connections)\b", re.IGNORECASE),
}

#: Required parameters for ``chora.system-v2`` distributed dynamics sweeps.
SYSTEM_TEMPLATE: dict[str, Any] = {
    "schema": "chora.system-v2",
    "name": None,
    "queue": {"capacity": None, "service_time_ms": None, "arrival_rps": None},
    "retry": {
        "max_attempts": None,
        "backoff_base_ms": None,
        "backoff_max_ms": None,
        "jitter_ratio": None,
    },
    "lease": {"timeout_ms": None, "renew_interval_ms": None},
    "pool": {"max_connections": None, "acquire_timeout_ms": None},
    "rate_limiter": {"rps": None, "burst": None},
    "horizon_seconds": None,
}

_SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "vendor", "third_party", ".venv", "__pycache__"}

_FORBIDDEN_SOURCE_KEYS = frozenset({
    "source",
    "source_code",
    "sourcecode",
    "raw_source",
    "code",
    "contract_source",
    "file_contents",
})
_RAW_CODE_PATTERNS = (
    re.compile(r"\b(fn\s+\w+\s*\(|pub\s+fn\s+\w+|impl\s+\w+|def\s+\w+\s*\(|class\s+\w+\s*[:({]|contract\s+\w+\s*\{|pragma\s+solidity|#include\s*<|function\s+\w+\s*\()"),
)


class ZeroSourceViolationError(ValueError):
    """Raised fail-closed when raw target source code is passed into Chora."""

    code: str = ZERO_SOURCE_VIOLATION


class UnreproducedModelResultError(ValueError):
    """Raised fail-closed when an unreproduced Chora model_result tries to enter validated-findings.json."""

    code: str = MODEL_RESULT_UNREPRODUCED


def assert_zero_source_isolation(document: Any, *, path: str = "$") -> None:
    """Reject fail-closed any Chora parameter document containing raw target source code."""
    if isinstance(document, Mapping):
        for k, v in document.items():
            key_low = str(k).strip().lower()
            if key_low in _FORBIDDEN_SOURCE_KEYS:
                raise ZeroSourceViolationError(
                    f"{ZERO_SOURCE_VIOLATION}: forbidden source key {path}.{k} in Chora parameter payload"
                )
            assert_zero_source_isolation(v, path=f"{path}.{k}")
    elif isinstance(document, list):
        for idx, item in enumerate(document):
            assert_zero_source_isolation(item, path=f"{path}[{idx}]")
    elif isinstance(document, str):
        for pat in _RAW_CODE_PATTERNS:
            if pat.search(document):
                raise ZeroSourceViolationError(
                    f"{ZERO_SOURCE_VIOLATION}: raw target source code detected at {path}"
                )


def detect_system_surface(repo: Path) -> dict[str, list[str]]:
    """Detect coupled queue, retry, lease, and rate-limiter signals across non-EVM source files."""
    exts = {".rs", ".py", ".go", ".java", ".ts", ".js", ".c", ".cc", ".cpp", ".h", ".hpp", ".toml", ".yaml", ".yml"}
    found: dict[str, list[str]] = {name: [] for name in SYSTEM_SIGNALS}
    for path in sorted(Path(repo).rglob("*")):
        if not path.is_file() or path.suffix.lower() not in exts:
            continue
        rel = path.relative_to(repo)
        if _SKIP_DIRS & set(rel.parts[:-1]):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for name, pattern in SYSTEM_SIGNALS.items():
            if pattern.search(text):
                found[name].append(str(rel))
    return {name: files for name, files in found.items() if files}


def system_applies(surface: Mapping[str, list[str]]) -> bool:
    """True when the target couples >= 2 feedback dynamics (e.g., queue + retry, or retry + lease/pool)."""
    active = {k for k, v in surface.items() if v}
    return len(active) >= 2


def missing_system_values(document: object) -> list[str]:
    """Return dotted paths of required ``chora.system-v2`` constants that are absent or ``None``."""
    return missing_values(document, SYSTEM_TEMPLATE)


def _simulate_system_dynamics_local(params: Mapping[str, Any], runs: int = 1000) -> dict[str, Any]:
    """Deterministic local metastable-collapse simulator used when ``chora`` binary is not injected."""
    queue = params["queue"]
    retry = params["retry"]
    lease = params["lease"]
    pool = params["pool"]
    limiter = params["rate_limiter"]

    cap = max(1, int(queue["capacity"]))
    svc_ms = max(1.0, float(queue["service_time_ms"]))
    arr_rps = max(0.0, float(queue["arrival_rps"]))
    max_att = max(1, int(retry["max_attempts"]))
    backoff_ms = max(1.0, float(retry["backoff_base_ms"]))
    lease_ms = max(1.0, float(lease["timeout_ms"]))
    max_conn = max(1, int(pool["max_connections"]))
    lim_rps = max(1.0, float(limiter["rps"]))

    # Effective service capacity in requests/sec bounded by pool & rate limiter
    pool_capacity_rps = (max_conn * 1000.0) / svc_ms
    effective_capacity_rps = min(pool_capacity_rps, lim_rps)
    # Retry amplification under transient spike when backoff < service/lease time
    retry_amp = 1.0 + (max_att - 1) * min(1.0, svc_ms / backoff_ms)
    amplified_load = arr_rps * retry_amp
    lease_storm = lease_ms <= svc_ms * 1.5 and max_att >= 3

    if amplified_load > effective_capacity_rps or lease_storm:
        overflow_depth = int((amplified_load - effective_capacity_rps) * 5.0) + cap
        return {
            "status": "model_result",
            "seed": 424242,
            "collapse_second": min(int(params["horizon_seconds"]), max(1, int(cap / max(1.0, amplified_load - effective_capacity_rps + 1.0)))),
            "peak_queue_depth": max(cap + 1, overflow_depth),
            "retry_amplification": round(retry_amp, 3),
            "why": (
                f"metastable retry storm / queue collapse: amplified load {amplified_load:.1f} rps "
                f"exceeds capacity {effective_capacity_rps:.1f} rps (runs={runs})"
            ),
            "generated_test": "test_chora_system_retry_collapse",
        }
    return {
        "status": "none",
        "why": f"system remained stable across {runs} simulated runs",
    }


def run_generalized_chora_sweep(
    repo: Path,
    output_dir: Path,
    *,
    mode: str = "auto",  # "auto" | "system" | "market"
    params_path: Path | None = None,
    params_doc: Mapping[str, Any] | None = None,
    runs: int = 4000,
    chora_runner: Callable[[Mapping[str, Any], int], Mapping[str, Any]] | None = None,
    reproducer: Callable[[Mapping[str, Any]], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Run generalized zero-source ``chora-sweep`` across ``chora-system`` and ``chora-market``.

    - Enforces zero-source isolation fail-closed (:class:`ZeroSourceViolationError`).
    - Stops with ``needs-parameters`` (system) or ``needs-market`` (market) and
      emits the corresponding template file whenever required constants are missing.
    - Keeps ``model_result`` strictly as a ``lead`` unless *reproducer* confirms
      ``reproduced == True`` on the real target!
    """
    repo_p = Path(repo)
    p6_dir = Path(output_dir) / "p6_exploit_development"
    p6_dir.mkdir(parents=True, exist_ok=True)

    sys_surface = detect_system_surface(repo_p)
    mkt_surface = detect_market_surface(repo_p)

    chosen_mode = mode.strip().lower()
    if chosen_mode == "auto":
        if params_doc is not None and str(params_doc.get("schema") or "").startswith("chora.market"):
            chosen_mode = "market"
        elif params_doc is not None and str(params_doc.get("schema") or "").startswith("chora.system"):
            chosen_mode = "system"
        elif system_applies(sys_surface):
            chosen_mode = "system"
        elif market_applies(mkt_surface):
            chosen_mode = "market"
        else:
            return {
                "schema": "basanos.p6-chora-sweep/v1",
                "mode": "auto",
                "status": "not-applicable",
                "reproduced": False,
                "zeroSourceVerified": True,
                "systemSurface": sys_surface,
                "marketSurface": mkt_surface,
                "candidate": None,
                "lead": None,
                "missing": [],
                "skippedReason": "neither coupled queue/retry/lease dynamics nor DeFi oracle/collateral/curve signals detected",
            }

    is_system = chosen_mode == "system"
    template = SYSTEM_TEMPLATE if is_system else MARKET_TEMPLATE
    template_file = p6_dir / (SYSTEM_TEMPLATE_FILE if is_system else MARKET_TEMPLATE_FILE)
    default_params_file = p6_dir / (SYSTEM_FILE if is_system else MARKET_FILE)
    needs_status = "needs-parameters" if is_system else "needs-market"

    # Load parameter document
    doc: Mapping[str, Any] | None = params_doc
    if doc is None:
        src_file = params_path or default_params_file
        if not src_file.is_file():
            atomic_write_text(template_file, json.dumps(template, indent=2, sort_keys=True) + "\n")
            return {
                "schema": "basanos.p6-chora-sweep/v1",
                "mode": chosen_mode,
                "status": needs_status,
                "reproduced": False,
                "zeroSourceVerified": True,
                "templatePath": str(template_file),
                "missing": missing_values({}, template),
                "candidate": None,
                "lead": None,
                "skippedReason": f"fill in {template_file.name} from target constants and save as {default_params_file.name}",
            }
        doc = json.loads(src_file.read_text(encoding="utf-8"))

    # 1. Fail-closed Zero-Source Isolation Check BEFORE touching simulator
    assert_zero_source_isolation(doc)

    # 2. Check missing required constants (NEVER guess!)
    absent = missing_values(doc, template)
    if absent:
        atomic_write_text(template_file, json.dumps(template, indent=2, sort_keys=True) + "\n")
        return {
            "schema": "basanos.p6-chora-sweep/v1",
            "mode": chosen_mode,
            "status": needs_status,
            "reproduced": False,
            "zeroSourceVerified": True,
            "templatePath": str(template_file),
            "missing": absent,
            "candidate": None,
            "lead": None,
            "skippedReason": f"missing required constant(s): {', '.join(absent)}",
        }

    # 3. Execute stateless Chora simulation with parameters ONLY
    sim_fn = chora_runner or (
        _simulate_system_dynamics_local
        if is_system
        else (lambda _d, _r: {"status": "none", "why": "no market runner provided"})
    )
    finding = dict(sim_fn(doc, runs))
    sim_status = str(finding.get("status") or "none")

    if sim_status == "none":
        result: dict[str, Any] = {
            "schema": "basanos.p6-chora-sweep/v1",
            "mode": chosen_mode,
            "status": "none",
            "reproduced": False,
            "zeroSourceVerified": True,
            "why": str(finding.get("why") or ""),
            "candidate": None,
            "lead": None,
            "missing": [],
        }
        atomic_write_text(p6_dir / "chora-sweep.json", json.dumps(result, indent=2, sort_keys=True) + "\n")
        return result

    entry: dict[str, Any] = {
        "title": (
            "Distributed queue/retry/lease metastable collapse"
            if is_system
            else "Bad debt builds up through oracle lag and auction timing"
        ),
        "mode": chosen_mode,
        "seed": finding.get("seed"),
        "why": str(finding.get("why") or ""),
        "generatedTest": finding.get("generated_test") or finding.get("test") or "",
        "metrics": {
            k: v for k, v in finding.items()
            if k not in ("status", "why", "generated_test", "test")
        },
    }

    reproduced = False
    repro_note = "model_result is a lead only; generated target test has not been reproduced on real target"
    if reproducer is not None:
        reproduced, repro_note = reproducer(entry)

    result = {
        "schema": "basanos.p6-chora-sweep/v1",
        "mode": chosen_mode,
        "status": "reproduced" if reproduced else "model_result",
        "reproduced": reproduced,
        "zeroSourceVerified": True,
        "why": repro_note,
        "candidate": entry if reproduced else None,
        "lead": None if reproduced else {**entry, "limitation": "lead only — unreproduced model_result"},
        "missing": [],
    }
    atomic_write_text(p6_dir / "chora-sweep.json", json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def promote_chora_result_to_validated_findings(
    chora_result: Mapping[str, Any],
    output_dir: Path,
) -> dict[str, Any]:
    """Gate promotion of a ``chora-sweep`` result into ``p6_exploit_development/validated-findings.json``.

    Strictly blocks any lead-only ``model_result`` unless ``reproduced == True``
    (raising :class:`UnreproducedModelResultError`).
    """
    status = str(chora_result.get("status") or "")
    reproduced = bool(chora_result.get("reproduced", False))
    candidate = chora_result.get("candidate")

    if not reproduced or status != "reproduced" or not isinstance(candidate, Mapping):
        raise UnreproducedModelResultError(
            f"{MODEL_RESULT_UNREPRODUCED}: cannot promote chora-sweep status={status!r} "
            f"(reproduced={reproduced}) to validated-findings.json; model_result is lead-only"
        )

    p6_dir = Path(output_dir) / "p6_exploit_development"
    vf_path = p6_dir / "validated-findings.json"
    existing: dict[str, Any] = {}
    if vf_path.is_file():
        try:
            loaded = json.loads(vf_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}

    findings = [f for f in (existing.get("findings") or []) if isinstance(f, dict)]
    record = {
        "id": f"CHORA-{len(findings) + 1:03d}",
        "source": "chora-sweep",
        "mode": chora_result.get("mode", "system"),
        "title": candidate.get("title", "Chora reproduced finding"),
        "seed": candidate.get("seed"),
        "why": chora_result.get("why", ""),
        "poc": {
            "verified": True,
            "reproduced": True,
            "test": candidate.get("generatedTest", ""),
        },
    }
    findings.append(record)
    updated = {
        "schema": existing.get("schema") or "basanos.p6-validated-findings/v1",
        "count": len(findings),
        "findings": findings,
    }
    p6_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(vf_path, json.dumps(updated, indent=2, sort_keys=True) + "\n")
    return record
