"""Tool #12: ``monitor_dryrun_replay`` — deterministic p10 dry-run signal verification (BASANOS-252).

Replays ``p6`` exploit traces and ``p5`` benign baseline traces against compiled
``p10`` monitors (EVM event/calldata watchers, ``Phylax`` Cilium Tetragon
``TracingPolicy`` rules, ``ADR-0014`` OTLP span assertions, and Kyverno/OPA/Cilium
policy rules) BEFORE ``monitor-placement``.

Mandatory Sabotage Gate (ADR-0015 §4.1 #12 & §8 ``BASANOS-252``):
- Every monitor MUST achieve ``tp == 100%`` (``tp_rate == 1.0`` across all
  applicable ``p6`` exploit traces) AND ``fp == 0`` (zero alerts on ``p5``
  benign baseline traces).
- Any monitor with ``tp_rate < 1.0`` or ``fp_count > 0`` is marked
  ``verified = False`` / ``status = "rejected"`` and blocked from
  ``monitor-placement``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text

MONITOR_DRYRUN_SCHEMA = "basanos.p10-monitor-dryrun/v1"


def _numeric(val: object) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(str(val))
    except (TypeError, ValueError):
        return None


def _eval_predicate(actual: Any, op: str, expected: Any) -> bool:
    op = str(op or "eq").strip().lower()
    if op in ("eq", "=="):
        return actual == expected or str(actual) == str(expected)
    if op in ("ne", "!="):
        return actual != expected and str(actual) != str(expected)
    if op == "in":
        if isinstance(expected, (list, tuple, set)):
            return actual in expected or str(actual) in {str(x) for x in expected}
        return str(actual) in str(expected)
    if op == "contains":
        return str(expected) in str(actual or "")
    if op == "prefix":
        return str(actual or "").startswith(str(expected))
    if op == "regex":
        return bool(re.search(str(expected), str(actual or "")))
    if op == "exists":
        return (actual is not None and actual != "") is bool(expected)
    a_num, e_num = _numeric(actual), _numeric(expected)
    if a_num is None or e_num is None:
        return False
    if op in ("gt", ">"):
        return a_num > e_num
    if op in ("gte", ">="):
        return a_num >= e_num
    if op in ("lt", "<"):
        return a_num < e_num
    if op in ("lte", "<="):
        return a_num <= e_num
    return False


def _lookup_field(trace: Mapping[str, Any], field_path: str) -> Any:
    """Resolve dotted field paths (e.g. ``attributes.http.status_code`` or flat keys)."""
    if field_path in trace:
        return trace[field_path]
    # Check inside common nested containers (attributes, args, event, kprobe, object)
    for container in ("attributes", "args", "event", "kprobe", "object", "metadata", "spec"):
        sub = trace.get(container)
        if isinstance(sub, Mapping) and field_path in sub:
            return sub[field_path]
    cur: Any = trace
    for part in field_path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _evaluate_matcher(matcher: Mapping[str, Any], trace: Mapping[str, Any]) -> bool:
    """Evaluate a compiled monitor's declarative ``matcher`` against a single trace event."""
    kind = str(matcher.get("kind") or "").strip().lower()

    # Optional event/syscall/span/resource type filter
    for key, trace_keys in (
        ("event", ("event", "eventName", "name")),
        ("call", ("call", "syscall", "kprobe", "uprobe", "function")),
        ("spanName", ("spanName", "span_name", "name")),
        ("selector", ("selector", "calldataSelector", "calldata")),
        ("resourceKind", ("resourceKind", "kind")),
    ):
        want = matcher.get(key)
        if want:
            actual = next((trace.get(tk) for tk in trace_keys if trace.get(tk) is not None), None)
            if actual is None:
                return False
            if isinstance(want, (list, tuple, set)):
                if str(actual) not in {str(w) for w in want}:
                    return False
            elif key == "selector":
                if not str(actual).lower().startswith(str(want).lower()):
                    return False
            elif str(actual) != str(want):
                return False

    # Required binary/path prefix (Tetragon TracingPolicy binary/args matchers)
    binary_prefix = matcher.get("binaryPrefix")
    if binary_prefix:
        actual_bin = str(trace.get("binary") or trace.get("process") or "")
        if not actual_bin.startswith(str(binary_prefix)):
            return False

    # Predicate list: ALL predicates must hold (conjunction)
    predicates = matcher.get("predicates") or ()
    for pred in predicates:
        if not isinstance(pred, Mapping):
            continue
        field = str(pred.get("field") or "")
        op = str(pred.get("op") or "eq")
        val = pred.get("value")
        actual = _lookup_field(trace, field)
        if not _eval_predicate(actual, op, val):
            return False

    # Any-of predicate groups (disjunction)
    any_of = matcher.get("anyOf") or ()
    if any_of:
        matched_any = False
        for pred in any_of:
            if isinstance(pred, Mapping):
                actual = _lookup_field(trace, str(pred.get("field") or ""))
                if _eval_predicate(actual, str(pred.get("op") or "eq"), pred.get("value")):
                    matched_any = True
                    break
        if not matched_any:
            return False

    # Ensure matcher wasn't completely empty
    has_criterion = bool(
        matcher.get("event")
        or matcher.get("call")
        or matcher.get("spanName")
        or matcher.get("selector")
        or matcher.get("resourceKind")
        or binary_prefix
        or predicates
        or any_of
    )
    if not has_criterion:
        # Fallback for raw Tetragon/OTLP/EVM compiled dicts without explicit matcher block
        if kind == "never":
            return False
        return False
    return True


def _extract_matcher_from_monitor(monitor: Mapping[str, Any]) -> Mapping[str, Any]:
    """Extract normalized matcher from a compiled monitor artifact (all 5 substrates)."""
    if isinstance(monitor.get("matcher"), Mapping):
        return monitor["matcher"]

    # Derive from Tetragon TracingPolicy spec if provided directly
    spec = monitor.get("spec")
    if monitor.get("kind") == "TracingPolicy" and isinstance(spec, Mapping):
        kprobes = spec.get("kprobes") or ()
        if kprobes and isinstance(kprobes[0], Mapping):
            kp = kprobes[0]
            preds: list[dict[str, Any]] = []
            for sel in kp.get("selectors") or ():
                if not isinstance(sel, Mapping):
                    continue
                for arg in sel.get("matchArgs") or ():
                    if isinstance(arg, Mapping):
                        vals = arg.get("values") or ()
                        op = str(arg.get("operator") or "Prefix").lower()
                        norm_op = "prefix" if op == "prefix" else ("eq" if op == "equal" else "in")
                        if vals:
                            preds.append({
                                "field": f"arg{arg.get('index', 0)}",
                                "op": norm_op,
                                "value": vals[0] if norm_op in ("prefix", "eq") else list(vals),
                            })
            return {"kind": "tetragon", "call": str(kp.get("call") or ""), "predicates": preds}

    # Derive from ADR-0014 OTLP span assertion
    if isinstance(monitor.get("spanAssertion"), Mapping):
        sa = monitor["spanAssertion"]
        return {
            "kind": "otlp_span",
            "spanName": sa.get("spanName"),
            "predicates": sa.get("predicates") or (),
        }

    return {}


def monitor_matches_trace(monitor: Mapping[str, Any], trace: Mapping[str, Any]) -> bool:
    """Return True iff *monitor* triggers an alert on *trace*."""
    matcher = _extract_matcher_from_monitor(monitor)
    if not matcher:
        return False
    return _evaluate_matcher(matcher, trace)


def _traces_for_monitor(
    monitor: Mapping[str, Any],
    traces: Sequence[Mapping[str, Any]],
) -> list[Mapping[str, Any]]:
    """Filter traces scoped to *monitor* (by ``monitorId`` or ``substrate`` when present)."""
    mid = str(monitor.get("id") or monitor.get("name") or "")
    sub = str(monitor.get("substrate") or "").strip().lower()
    scoped: list[Mapping[str, Any]] = []
    for t in traces:
        t_mid = str(t.get("monitorId") or "")
        t_sub = str(t.get("substrate") or "").strip().lower()
        if t_mid and mid and t_mid != mid:
            continue
        if t_sub and sub and t_sub != sub:
            continue
        scoped.append(t)
    return scoped


def monitor_dryrun_replay(
    monitors: Sequence[Mapping[str, Any]],
    *,
    exploit_traces: Sequence[Mapping[str, Any]],
    benign_traces: Sequence[Mapping[str, Any]],
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Replay ``p6`` exploit traces and ``p5`` benign traces against compiled ``p10`` monitors.

    Enforces ``tp == 100%`` (``tpRate == 1.0``) and ``fp == 0`` (``fpCount == 0``)
    for every monitor before ``monitor-placement``. Any monitor missing an exploit
    trace or alerting on a benign trace is rejected (``verified = False``).
    """
    results: list[dict[str, Any]] = []
    verified_ids: list[str] = []
    rejected_ids: list[str] = []

    for idx, mon in enumerate(monitors, start=1):
        mid = str(mon.get("id") or mon.get("name") or f"MON-{idx:03d}")
        substrate = str(mon.get("substrate") or "evm_protocol")
        exp_set = _traces_for_monitor(mon, exploit_traces)
        ben_set = _traces_for_monitor(mon, benign_traces)

        tp_traces: list[str] = []
        fn_traces: list[str] = []
        for t_idx, trace in enumerate(exp_set, start=1):
            tid = str(trace.get("id") or trace.get("traceId") or f"exploit-{t_idx}")
            if monitor_matches_trace(mon, trace):
                tp_traces.append(tid)
            else:
                fn_traces.append(tid)

        fp_traces: list[str] = []
        tn_traces: list[str] = []
        for t_idx, trace in enumerate(ben_set, start=1):
            tid = str(trace.get("id") or trace.get("traceId") or f"benign-{t_idx}")
            if monitor_matches_trace(mon, trace):
                fp_traces.append(tid)
            else:
                tn_traces.append(tid)

        exp_total = len(exp_set)
        ben_total = len(ben_set)
        tp_rate = round(len(tp_traces) / exp_total, 4) if exp_total > 0 else 0.0
        fp_count = len(fp_traces)
        fp_rate = round(fp_count / ben_total, 4) if ben_total > 0 else 0.0

        reasons: list[str] = []
        if exp_total == 0:
            reasons.append("no_exploit_traces_replayed")
        elif tp_rate < 1.0:
            reasons.append(f"tp_below_100pct ({len(tp_traces)}/{exp_total} missed: {', '.join(fn_traces)})")
        if fp_count > 0:
            reasons.append(f"false_positive_on_benign_traces ({fp_count}/{ben_total} fired: {', '.join(fp_traces)})")

        verified = exp_total > 0 and tp_rate == 1.0 and fp_count == 0
        if verified:
            verified_ids.append(mid)
        else:
            rejected_ids.append(mid)

        results.append({
            "monitorId": mid,
            "substrate": substrate,
            "backend": str(mon.get("backend") or ""),
            "status": "verified" if verified else "rejected",
            "verified": verified,
            "tp": len(tp_traces),
            "fn": len(fn_traces),
            "fp": fp_count,
            "tn": len(tn_traces),
            "exploitTraceCount": exp_total,
            "benignTraceCount": ben_total,
            "tpRate": tp_rate,
            "fpRate": fp_rate,
            "missedExploitTraces": fn_traces,
            "falsePositiveTraces": fp_traces,
            "rejectionReasons": reasons,
        })

    all_passed = bool(results) and not rejected_ids
    payload: dict[str, Any] = {
        "schema": MONITOR_DRYRUN_SCHEMA,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "allPassed": all_passed,
        "monitorCount": len(results),
        "verifiedCount": len(verified_ids),
        "rejectedCount": len(rejected_ids),
        "verifiedMonitorIds": verified_ids,
        "rejectedMonitorIds": rejected_ids,
        "results": results,
    }
    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "monitor-dryrun-replay.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


__all__ = [
    "MONITOR_DRYRUN_SCHEMA",
    "monitor_dryrun_replay",
    "monitor_matches_trace",
]
