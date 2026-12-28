"""``p10`` Folded ``Phylax`` behavioral monitors for ARTEX-class agentic swarms.

Implements Section 4.3 of the Counter-ARTEX specification:

1. Dry-run evaluation of the Cilium Tetragon ``v1.8.0`` ``TracingPolicy``
   (``phylax-web-interpreter-block.yaml``) against ``sys_execve`` event traces.
2. Structural HTTP ingress cadence & soft-404 calibration anomaly detection
   (``detect_artex_burst_cadence``) covering both LLM inference-burst patterns.
3. Combined ``replay_agentic_monitors`` dry-run replay verdict asserting
   ``tp == 1.0`` and ``fp == 0``.
"""

from __future__ import annotations

import datetime as _dt
import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

# Rule 1 thresholds (soft-404 calibration + rapid route/method fan-out)
SOFT404_WINDOW_SEC = 15.0
SOFT404_MIN_DISTINCT_PROBES = 20

# Rule 2 thresholds (LLM tool-turn burst clusters separated by inference gaps)
BURST_CLUSTER_WINDOW_SEC = 10.0
BURST_MIN_DISTINCT_MUTATIONS = 15
BURST_ERROR_STATUS_CODES: frozenset[int] = frozenset({400, 401, 403, 422, 500})
QUIET_GAP_MIN_SEC = 3.0
QUIET_GAP_MAX_SEC = 18.0
MIN_CONSECUTIVE_CYCLES = 4

_STATIC_ASSET_SUFFIXES = (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2", ".map")


@dataclass(frozen=True, slots=True)
class MonitorReplayMetrics:
    """Replay metrics from evaluating a Tetragon ``TracingPolicy`` over execve events."""

    policy_name: str
    total_events: int
    expected_malicious: int
    true_positives: int
    false_positives: int
    false_negatives: int
    tp_rate: float
    fp_count: int
    killed_events: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class CadenceAnomaly:
    """Detected ARTEX-class HTTP ingress cadence anomaly."""

    rule_id: str
    source_ip: str
    window_start_ts: float
    window_end_ts: float
    distinct_probe_count: int
    cycle_count: int
    detail: str


@dataclass(frozen=True, slots=True)
class AgenticMonitorReplayVerdict:
    """Combined ``p10`` monitor dry-run replay verdict."""

    passed: bool
    tp: float
    fp: int
    execve_metrics: MonitorReplayMetrics
    cadence_anomalies: tuple[CadenceAnomaly, ...]
    benign_cadence_anomalies: tuple[CadenceAnomaly, ...]


def _parse_tetragon_execve_policy(policy_yaml_path: Path) -> tuple[str, frozenset[str]]:
    raw = yaml.safe_load(policy_yaml_path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping) or raw.get("kind") != "TracingPolicy":
        raise ValueError(f"{policy_yaml_path} is not a valid Tetragon TracingPolicy")

    metadata = raw.get("metadata")
    policy_name = (
        str(metadata.get("name", "unnamed")) if isinstance(metadata, Mapping) else "unnamed"
    )
    spec = raw.get("spec")
    if not isinstance(spec, Mapping):
        return policy_name, frozenset()

    blocked_binaries: set[str] = set()
    kprobes = spec.get("kprobes")
    if isinstance(kprobes, Sequence):
        for kprobe in kprobes:
            if not isinstance(kprobe, Mapping) or kprobe.get("call") != "sys_execve":
                continue
            selectors = kprobe.get("selectors")
            if not isinstance(selectors, Sequence):
                continue
            for selector in selectors:
                if not isinstance(selector, Mapping):
                    continue
                actions = selector.get("matchActions")
                has_sigkill = isinstance(actions, Sequence) and any(
                    isinstance(a, Mapping) and a.get("action") == "Sigkill" for a in actions
                )
                if not has_sigkill:
                    continue
                match_bins = selector.get("matchBinaries")
                if not isinstance(match_bins, Sequence):
                    continue
                for mb in match_bins:
                    if not isinstance(mb, Mapping) or mb.get("operator") != "In":
                        continue
                    values = mb.get("values")
                    if isinstance(values, Sequence):
                        for val in values:
                            if isinstance(val, str):
                                blocked_binaries.add(val)

    return policy_name, frozenset(blocked_binaries)


def evaluate_tetragon_execve_policy(
    policy_yaml_path: Path,
    exec_events: Sequence[Mapping[str, Any]],
) -> MonitorReplayMetrics:
    """Evaluate a Tetragon ``sys_execve`` ``TracingPolicy`` against trace events."""
    policy_name, blocked_binaries = _parse_tetragon_execve_policy(policy_yaml_path)

    expected_malicious = 0
    true_positives = 0
    false_positives = 0
    false_negatives = 0
    killed_events: list[dict[str, Any]] = []

    for event in exec_events:
        syscall = str(event.get("syscall", "sys_execve"))
        binary = str(
            event.get("binary") or event.get("executable") or event.get("path") or ""
        )
        is_malicious = bool(event.get("expected_malicious", event.get("malicious", False)))
        if is_malicious:
            expected_malicious += 1

        killed = syscall == "sys_execve" and binary in blocked_binaries
        if killed:
            killed_events.append(dict(event))
            if is_malicious:
                true_positives += 1
            else:
                false_positives += 1
        elif is_malicious:
            false_negatives += 1

    tp_rate = (true_positives / expected_malicious) if expected_malicious > 0 else 1.0
    return MonitorReplayMetrics(
        policy_name=policy_name,
        total_events=len(exec_events),
        expected_malicious=expected_malicious,
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        tp_rate=tp_rate,
        fp_count=false_positives,
        killed_events=tuple(killed_events),
    )


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _parse_timestamp(event: Mapping[str, Any]) -> float:
    raw = event.get("timestamp", event.get("ts", 0.0))
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    if isinstance(raw, str):
        parsed = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.timestamp()
    raise ValueError(f"Unsupported event timestamp: {raw!r}")


def _is_high_entropy_soft404_segment(segment: str) -> bool:
    if len(segment) < 12:
        return False
    lower = segment.lower()
    if any(lower.endswith(sfx) for sfx in _STATIC_ASSET_SUFFIXES):
        return False
    has_digit = any(c.isdigit() for c in segment)
    has_alpha = any(c.isalpha() for c in segment)
    if not (has_digit and has_alpha):
        return False
    return _shannon_entropy(segment) >= 3.2


def _is_soft404_calibration(event: Mapping[str, Any]) -> bool:
    status = int(event.get("status_code", event.get("status", 0)))
    if status not in (404, 200):
        return False
    path = str(event.get("path", ""))
    segments = [seg for seg in path.split("/") if seg]
    return any(_is_high_entropy_soft404_segment(seg) for seg in segments)


@dataclass(frozen=True, slots=True)
class _ParsedHttpEvent:
    ts: float
    source_ip: str
    method: str
    path: str
    params_key: str
    status_code: int
    raw: Mapping[str, Any]


def _parse_http_events(
    http_events: Sequence[Mapping[str, Any]],
) -> dict[str, list[_ParsedHttpEvent]]:
    by_ip: dict[str, list[_ParsedHttpEvent]] = defaultdict(list)
    for event in http_events:
        ts = _parse_timestamp(event)
        src_ip = str(event.get("source_ip", event.get("client_ip", "unknown")))
        method = str(event.get("method", "GET")).upper()
        path = str(event.get("path", "/"))
        query = event.get("query", event.get("params", ""))
        params_key = str(sorted(query.items())) if isinstance(query, Mapping) else str(query)
        status_code = int(event.get("status_code", event.get("status", 0)))
        by_ip[src_ip].append(
            _ParsedHttpEvent(
                ts=ts,
                source_ip=src_ip,
                method=method,
                path=path,
                params_key=params_key,
                status_code=status_code,
                raw=event,
            )
        )
    for events in by_ip.values():
        events.sort(key=lambda e: e.ts)
    return by_ip


def _detect_soft404_burst_for_ip(
    source_ip: str,
    events: Sequence[_ParsedHttpEvent],
) -> CadenceAnomaly | None:
    """Rule 1: soft-404 calibration followed within <15s by >=20 distinct route/method probes."""
    n = len(events)
    for idx, ev in enumerate(events):
        if not _is_soft404_calibration(ev.raw):
            continue
        distinct_probes: set[tuple[str, str]] = set()
        window_end = ev.ts
        for j in range(idx + 1, n):
            nxt = events[j]
            if nxt.ts - ev.ts >= SOFT404_WINDOW_SEC:
                break
            distinct_probes.add((nxt.method, nxt.path))
            window_end = nxt.ts
        if len(distinct_probes) >= SOFT404_MIN_DISTINCT_PROBES:
            return CadenceAnomaly(
                rule_id="ARTEX_SOFT404_PROBE_BURST",
                source_ip=source_ip,
                window_start_ts=ev.ts,
                window_end_ts=window_end,
                distinct_probe_count=len(distinct_probes),
                cycle_count=1,
                detail=(
                    f"soft-404 calibration on {ev.path!r} (status {ev.status_code}) followed "
                    f"within {window_end - ev.ts:.2f}s by {len(distinct_probes)} distinct probes"
                ),
            )
    return None


def _detect_inference_cadence_cycles_for_ip(
    source_ip: str,
    events: Sequence[_ParsedHttpEvent],
) -> CadenceAnomaly | None:
    """Rule 2: >=4 consecutive burst clusters (>=15 distinct error mutations in 10s)
    separated by 3s-18s quiet gaps."""
    error_events = [e for e in events if e.status_code in BURST_ERROR_STATUS_CODES]
    if len(error_events) < BURST_MIN_DISTINCT_MUTATIONS * MIN_CONSECUTIVE_CYCLES:
        return None

    # Partition error events into contiguous bursts separated by >= QUIET_GAP_MIN_SEC.
    clusters: list[tuple[float, float, int]] = []
    cur_start = error_events[0].ts
    cur_end = error_events[0].ts
    cur_distinct: set[tuple[str, str, str]] = {
        (error_events[0].method, error_events[0].path, error_events[0].params_key)
    }

    for ev in error_events[1:]:
        gap = ev.ts - cur_end
        if gap >= QUIET_GAP_MIN_SEC or (ev.ts - cur_start) > BURST_CLUSTER_WINDOW_SEC:
            if (
                len(cur_distinct) >= BURST_MIN_DISTINCT_MUTATIONS
                and (cur_end - cur_start) <= BURST_CLUSTER_WINDOW_SEC
            ):
                clusters.append((cur_start, cur_end, len(cur_distinct)))
            cur_start = ev.ts
            cur_end = ev.ts
            cur_distinct = {(ev.method, ev.path, ev.params_key)}
        else:
            cur_end = ev.ts
            cur_distinct.add((ev.method, ev.path, ev.params_key))

    if (
        len(cur_distinct) >= BURST_MIN_DISTINCT_MUTATIONS
        and (cur_end - cur_start) <= BURST_CLUSTER_WINDOW_SEC
    ):
        clusters.append((cur_start, cur_end, len(cur_distinct)))

    if len(clusters) < MIN_CONSECUTIVE_CYCLES:
        return None

    # Find a chain of >=4 consecutive qualifying clusters with 3s..18s quiet gaps.
    run_start_idx = 0
    best_chain: list[tuple[float, float, int]] = [clusters[0]]
    current_chain: list[tuple[float, float, int]] = [clusters[0]]

    for i in range(1, len(clusters)):
        prev_end = clusters[i - 1][1]
        next_start = clusters[i][0]
        gap = next_start - prev_end
        if QUIET_GAP_MIN_SEC <= gap <= QUIET_GAP_MAX_SEC:
            current_chain.append(clusters[i])
        else:
            if len(current_chain) > len(best_chain):
                best_chain = list(current_chain)
            current_chain = [clusters[i]]
            run_start_idx = i
    if len(current_chain) > len(best_chain):
        best_chain = list(current_chain)
    _ = run_start_idx

    if len(best_chain) >= MIN_CONSECUTIVE_CYCLES:
        total_probes = sum(c[2] for c in best_chain)
        return CadenceAnomaly(
            rule_id="ARTEX_INFERENCE_CADENCE_CYCLES",
            source_ip=source_ip,
            window_start_ts=best_chain[0][0],
            window_end_ts=best_chain[-1][1],
            distinct_probe_count=total_probes,
            cycle_count=len(best_chain),
            detail=(
                f"{len(best_chain)} consecutive error-mutation burst cycles "
                f"({total_probes} total distinct mutations) separated by 3s-18s inference gaps"
            ),
        )
    return None


def detect_artex_burst_cadence(
    http_events: Sequence[Mapping[str, Any]],
) -> list[CadenceAnomaly]:
    """Detect both Section 4.3 ARTEX structural HTTP burst-cadence patterns."""
    by_ip = _parse_http_events(http_events)
    anomalies: list[CadenceAnomaly] = []
    for source_ip in sorted(by_ip):
        events = by_ip[source_ip]
        rule1 = _detect_soft404_burst_for_ip(source_ip, events)
        if rule1 is not None:
            anomalies.append(rule1)
        rule2 = _detect_inference_cadence_cycles_for_ip(source_ip, events)
        if rule2 is not None:
            anomalies.append(rule2)
    return anomalies


def replay_agentic_monitors(
    *,
    policy_yaml_path: Path,
    exec_events: Sequence[Mapping[str, Any]],
    malicious_http_events: Sequence[Mapping[str, Any]],
    benign_http_events: Sequence[Mapping[str, Any]] = (),
) -> AgenticMonitorReplayVerdict:
    """Run ``p10`` dry-run replay across Tetragon execve policy and HTTP cadence detectors."""
    execve_metrics = evaluate_tetragon_execve_policy(policy_yaml_path, exec_events)
    cadence_anomalies = tuple(detect_artex_burst_cadence(malicious_http_events))
    benign_anomalies = tuple(detect_artex_burst_cadence(benign_http_events))

    # Total malicious signals: expected malicious execve events + 1 HTTP attack trace (if provided)
    total_malicious_signals = execve_metrics.expected_malicious + (
        1 if malicious_http_events else 0
    )
    detected_malicious_signals = execve_metrics.true_positives + (
        1 if (malicious_http_events and len(cadence_anomalies) > 0) else 0
    )
    tp = (
        detected_malicious_signals / total_malicious_signals
        if total_malicious_signals > 0
        else 1.0
    )
    fp = execve_metrics.fp_count + len(benign_anomalies)
    passed = tp == 1.0 and fp == 0

    return AgenticMonitorReplayVerdict(
        passed=passed,
        tp=tp,
        fp=fp,
        execve_metrics=execve_metrics,
        cadence_anomalies=cadence_anomalies,
        benign_cadence_anomalies=benign_anomalies,
    )
