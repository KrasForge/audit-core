"""Multi-Substrate ``p6`` Refutation Obligations & Exploit Chaining (BASANOS-247).

Implements:
- :func:`prepare_multi_substrate_refutations` & :func:`apply_multi_substrate_refutations`:
  - Generalizes ``p6`` refutation obligations beyond EVM to cover infrastructure
    and service dismissals such as ``"mitigated_by_reverse_proxy"``,
    ``"mitigated_by_waf"``, ``"mitigated_by_api_gateway"``, ``"internal_only"``,
    ``"harmless"``, and ``"benign"``.
  - **Sabotage gate (BASANOS-247)**: dismissing a bug as
    ``"mitigated_by_reverse_proxy"`` automatically triggers a
    ``reverse_proxy_bypass_obligation`` that checks ``deployment-set.json`` for
    direct-pod / internal-service reachability (ClusterIP/NodePort/hostPort
    exposure, missing Cilium/K8s NetworkPolicy ingress restriction, disabled
    mTLS, or lateral pod-to-pod access).
- :func:`build_multi_substrate_exploit_chains`:
  - Chains multi-substrate primitives (e.g., ``info-leak`` -> ``ssrf`` ->
    ``privesc`` or ``race-condition`` -> ``memory-corruption``) over a directed
    capability graph and writes ``p6_exploit_development/exploit-chains.json``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text

PROXY_DISMISSAL_REASONS = frozenset({
    "mitigated_by_reverse_proxy",
    "mitigated_by_waf",
    "mitigated_by_api_gateway",
    "mitigated_by_ingress",
    "mitigated_by_outer_layer",
})

GENERAL_DISMISSAL_REASONS = frozenset({
    "harmless",
    "benign",
    "unreachable",
    "internal_only",
    "not_exploitable",
    "griefing",
})

_SEVERITY_SCORE: dict[str, int] = {
    "informational": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}
_SCORE_TO_SEVERITY: dict[int, str] = {v: k for k, v in _SEVERITY_SCORE.items()}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def _load_deployment_set(output_dir: Path | None, explicit: Mapping[str, Any] | None) -> dict[str, Any]:
    if explicit is not None:
        return dict(explicit)
    if output_dir is None:
        return {}
    for rel in (
        "p0_scoping/deployment-set.json",
        "deployment-set.json",
    ):
        cand = Path(output_dir) / rel
        if cand.is_file():
            return _read_json(cand)
    return {}


def _inspect_direct_pod_reachability(
    deployment_set: Mapping[str, Any],
    *,
    service_name: str = "",
) -> dict[str, Any]:
    """Check ``deployment-set`` for direct-pod or internal-service reachability bypassing a reverse proxy."""
    services = [
        s for s in (deployment_set.get("services") or deployment_set.get("workloads") or [])
        if isinstance(s, Mapping)
    ]
    matching = [
        s for s in services
        if not service_name or str(s.get("name") or "").lower() == service_name.lower()
    ] or services

    exposure_paths: list[dict[str, Any]] = []
    for svc in matching:
        sname = str(svc.get("name") or "service")
        netpol_restricted = bool(svc.get("networkPolicyRestrictsToProxy", False))
        mtls_strict = bool(svc.get("mtlsStrict", False))
        direct_pod = bool(svc.get("directPodReachable", False))
        cluster_ip = bool(svc.get("clusterIpExposed", False))
        node_port = bool(svc.get("nodePort") or svc.get("hostPort"))
        internal_mesh = bool(svc.get("internalServiceReachable", False))

        reasons: list[str] = []
        if direct_pod:
            reasons.append("directPodReachable=true in deployment-set")
        if cluster_ip and not netpol_restricted:
            reasons.append("ClusterIP exposed without proxy-only NetworkPolicy")
        if node_port:
            reasons.append("NodePort/hostPort bypasses reverse proxy")
        if internal_mesh and not mtls_strict:
            reasons.append("internal service reachable without strict mTLS proxy identity")
        if not netpol_restricted and not mtls_strict and not reasons:
            reasons.append("no proxy-only NetworkPolicy or strict mTLS declared in deployment-set")

        if reasons:
            exposure_paths.append({
                "service": sname,
                "namespace": str(svc.get("namespace") or "default"),
                "port": svc.get("port"),
                "reasons": reasons,
            })

    # If deployment-set is empty, we cannot prove the proxy cannot be bypassed (fail-open obligation)
    unverified_topology = len(matching) == 0
    return {
        "checkedDeploymentSet": bool(deployment_set),
        "serviceCountChecked": len(matching),
        "directPodOrInternalReachable": bool(exposure_paths),
        "topologyUnverified": unverified_topology,
        "exposurePaths": exposure_paths,
    }


def prepare_multi_substrate_refutations(
    output_dir: Path,
    *,
    dismissed_findings: Sequence[Mapping[str, Any]],
    deployment_set: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate multi-substrate ``p6`` refutation obligations from dismissed findings.

    Any dismissal matching ``mitigated_by_reverse_proxy`` (or sibling outer-layer
    mitigation claims) automatically triggers a ``reverse_proxy_bypass_obligation``
    checking ``deployment-set`` for direct-pod and internal-service reachability.
    """
    out = Path(output_dir)
    dep_set = _load_deployment_set(out, deployment_set)
    obligations: list[dict[str, Any]] = []

    for idx, item in enumerate(dismissed_findings, start=1):
        fid = str(item.get("id") or item.get("findingId") or f"DISM-{idx:03d}")
        reason_raw = str(item.get("dismissalReason") or item.get("reason") or "").strip().lower()
        normalized = reason_raw.replace(" ", "_").replace("-", "_")
        service_name = str(item.get("service") or item.get("targetService") or "")
        substrate = str(item.get("substrate") or "app_service")
        site = str(item.get("site") or item.get("affectedCode") or "")

        is_proxy_claim = (
            normalized in PROXY_DISMISSAL_REASONS
            or "reverse_proxy" in normalized
            or "reverse proxy" in reason_raw
            or "waf" in normalized
            or "api_gateway" in normalized
        )

        if is_proxy_claim:
            reach = _inspect_direct_pod_reachability(dep_set, service_name=service_name)
            obligations.append({
                "obligationId": f"REF-{idx:03d}",
                "findingId": fid,
                "substrate": substrate,
                "site": site,
                "dismissalReason": reason_raw or "mitigated_by_reverse_proxy",
                "obligationKind": "reverse_proxy_bypass_obligation",
                "requiredCheck": "deployment-set direct-pod and internal-service reachability",
                "deploymentSetCheck": reach,
                "autoRefutationSignal": bool(reach["directPodOrInternalReachable"] or reach["topologyUnverified"]),
                "instructions": (
                    "Verify whether an attacker with internal/SSRF/lateral pod access or "
                    "direct NodePort/ClusterIP reachability can hit the target service "
                    "directly, bypassing the reverse proxy."
                ),
            })
        elif normalized in GENERAL_DISMISSAL_REASONS or reason_raw:
            obligations.append({
                "obligationId": f"REF-{idx:03d}",
                "findingId": fid,
                "substrate": substrate,
                "site": site,
                "dismissalReason": reason_raw,
                "obligationKind": "adversarial_refutation_obligation",
                "requiredCheck": "construct concrete precondition or exploit chain falsifying dismissal",
                "autoRefutationSignal": False,
                "instructions": (
                    "Attempt to falsify this dismissal with a concrete attacker sequence, "
                    "unverified precondition, or multi-step exploit chain."
                ),
            })

    payload: dict[str, Any] = {
        "schema": "basanos.p6-refutation-obligations/v1",
        "obligationCount": len(obligations),
        "obligations": obligations,
        "generatedAt": _now_iso(),
    }
    _write_json(out / "p6_exploit_development" / "refutation-obligations.json", payload)
    return payload


def apply_multi_substrate_refutations(
    output_dir: Path,
    verdicts: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Record multi-substrate refutation verdicts into ``p6_exploit_development/refutations.json``."""
    out = Path(output_dir)
    p6_dir = out / "p6_exploit_development"
    ref_path = p6_dir / "refutations.json"
    existing_doc = _read_json(ref_path)
    existing_by_id: dict[str, dict[str, Any]] = {
        str(v["findingId"]): dict(v)
        for v in (existing_doc.get("verdicts") or [])
        if isinstance(v, dict) and v.get("findingId")
    }

    norm_list: list[Mapping[str, Any]]
    if isinstance(verdicts, Mapping):
        norm_list = [{"findingId": k, **v} for k, v in verdicts.items() if isinstance(v, Mapping)]
    else:
        norm_list = list(verdicts)

    applied: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    reopened: list[dict[str, Any]] = []

    for v in norm_list:
        fid = str(v.get("findingId") or v.get("conclusionId") or "").strip()
        if not fid:
            skipped.append({"findingId": "", "reason": "missing findingId"})
            continue
        if fid in existing_by_id:
            skipped.append({"findingId": fid, "reason": "verdict already recorded"})
            continue
        if "refuted" not in v:
            skipped.append({"findingId": fid, "reason": "missing required 'refuted' boolean"})
            continue

        rec = {
            "findingId": fid,
            "obligationId": str(v.get("obligationId") or ""),
            "refuted": bool(v["refuted"]),
            "rationale": str(v.get("rationale") or ""),
            "bypassPath": str(v.get("bypassPath") or v.get("attackPath") or ""),
            "proposedSeverity": str(v.get("proposedSeverity") or ""),
            "recordedAt": _now_iso(),
        }
        existing_by_id[fid] = rec
        applied.append(rec)
        if rec["refuted"]:
            reopened.append(rec)

    all_verdicts = [existing_by_id[k] for k in sorted(existing_by_id)]
    payload: dict[str, Any] = {
        "schema": "basanos.p6-refutations/v1",
        "appliedCount": len(applied),
        "skippedCount": len(skipped),
        "reopenedCount": len(reopened),
        "reopened": reopened,
        "applied": applied,
        "skipped": skipped,
        "verdicts": all_verdicts,
    }
    _write_json(ref_path, payload)
    return payload


# ── Multi-Substrate Exploit Chains (BASANOS-247) ─────────────────────────────


def build_multi_substrate_exploit_chains(
    output_dir: Path,
    *,
    primitives: Sequence[Mapping[str, Any]],
    max_chain_length: int = 5,
) -> dict[str, Any]:
    """Discover & score multi-substrate exploit chains from capability-tagged primitives.

    Each primitive dict has:
    ``{id, title, substrate, severity, requires: [cap, ...], provides: [cap, ...], cost?: float, payoff?: float}``.

    Chains e.g.:
    - ``info-leak`` (provides ``internal_endpoint``) -> ``ssrf`` (requires ``internal_endpoint``, provides ``direct_pod_access``) -> ``privesc`` (requires ``direct_pod_access``, provides ``cluster_admin``)
    - ``race-condition`` (provides ``dangling_ptr``) -> ``memory-corruption`` (requires ``dangling_ptr``, provides ``code_execution``)
    """
    nodes: list[dict[str, Any]] = []
    for idx, p in enumerate(primitives, start=1):
        nodes.append({
            "id": str(p.get("id") or f"PRIM-{idx:03d}"),
            "title": str(p.get("title") or ""),
            "substrate": str(p.get("substrate") or "app_service"),
            "severity": str(p.get("severity") or "medium").lower(),
            "requires": [str(c) for c in (p.get("requires") or ())],
            "provides": [str(c) for c in (p.get("provides") or ())],
            "cost": float(p.get("cost") or 1.0),
            "payoff": float(p.get("payoff") or 10.0),
        })

    # Build directed adjacency: A -> B if A.provides intersects B.requires
    adj: dict[int, list[int]] = {i: [] for i in range(len(nodes))}
    for i, a in enumerate(nodes):
        prov = set(a["provides"])
        if not prov:
            continue
        for j, b in enumerate(nodes):
            if i == j:
                continue
            req = set(b["requires"])
            if req and (prov & req):
                adj[i].append(j)

    # DFS from entry primitives (those with empty requires) or any node with outgoing edges
    starts = [i for i, n in enumerate(nodes) if not n["requires"]] or list(range(len(nodes)))
    raw_chains: list[list[int]] = []

    def _dfs(path: list[int]) -> None:
        last = path[-1]
        extended = False
        if len(path) < max_chain_length:
            for nxt in adj[last]:
                if nxt not in path:
                    extended = True
                    _dfs([*path, nxt])
        if not extended and len(path) >= 2:
            raw_chains.append(list(path))

    for s in starts:
        _dfs([s])

    chains: list[dict[str, Any]] = []
    for cidx, idxs in enumerate(raw_chains, start=1):
        steps = [nodes[i] for i in idxs]
        substrates_crossed = sorted({st["substrate"] for st in steps})
        max_sev_score = max(_SEVERITY_SCORE.get(st["severity"], 2) for st in steps)
        # Chaining >= 2 primitives escalates composite severity by 1 tier (capped at critical)
        composite_score = min(5, max_sev_score + 1)
        total_cost = round(sum(st["cost"] for st in steps), 2)
        total_payoff = round(max(st["payoff"] for st in steps), 2)
        chains.append({
            "chainId": f"CHAIN-{cidx:03d}",
            "stepCount": len(steps),
            "primitiveIds": [st["id"] for st in steps],
            "substrates": substrates_crossed,
            "crossSubstrate": len(substrates_crossed) > 1,
            "compositeSeverity": _SCORE_TO_SEVERITY[composite_score],
            "estimatedCost": total_cost,
            "estimatedPayoff": total_payoff,
            "steps": [
                {
                    "id": st["id"],
                    "title": st["title"],
                    "substrate": st["substrate"],
                    "requires": st["requires"],
                    "provides": st["provides"],
                }
                for st in steps
            ],
        })

    chains.sort(key=lambda c: (-_SEVERITY_SCORE.get(c["compositeSeverity"], 0), -c["stepCount"], c["chainId"]))

    payload: dict[str, Any] = {
        "schema": "basanos.p6-exploit-chains/v1",
        "chainCount": len(chains),
        "chains": chains,
        "generatedAt": _now_iso(),
    }
    _write_json(Path(output_dir) / "p6_exploit_development" / "exploit-chains.json", payload)
    return payload
