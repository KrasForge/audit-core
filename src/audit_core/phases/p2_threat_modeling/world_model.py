"""Phase 2 — cross-chain "world model": message catalog + cross-instance invariants.

A single-instance analysis cannot see the properties that only exist *across*
instances: that Σ borrows across chains stays ≤ Σ collateral, that a repay on
chain B mirrors the debt on chain A, that a message can't be replayed on a third
chain. The LEND run detected 18/24 Highs by improvising this reasoning in the
agent layer; this producer makes it structured so it is consistent and complete,
not improvised (#1977 — an enhancement behind severity/promotion, filed here).

Two artifacts:

- :func:`run_message_catalog` — ``message-catalog.json``: every cross-chain
  message as a typed edge ``srcFn → (payload) → dstHandler`` plus its delivery
  semantics (ordered / replay-protected / peer-authenticated / failable). The
  delivery-semantics assumption is load-bearing: get it wrong and a real
  replay/reorder bug becomes a miss or a false positive, so each edge states it
  explicitly from the detected patterns.
- :func:`run_cross_instance_invariants` — ``cross-instance-invariants.json``: the
  ~5 global invariant families (conservation, valuation-coherence,
  ordering-atomicity, round-trip-mirror, message-liveness) as machine-checkable
  templates the p5 two-instance harness compiles into asserts.

Both are deterministic; they read the cross-chain code scan, the deployment set,
and the value flow and assemble structured schemas — no LLM call.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    CrossInstanceInvariant,
    CrossInstanceInvariants,
    MessageCatalog,
    MessageEdge,
)
from audit_core.runner import log

PHASE = "2-world-model"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _qual(hit: dict) -> str:
    """Contract.function label for a message-pattern hit."""
    c = str(hit.get("contract", "") or "")
    f = str(hit.get("function", "") or "")
    return f"{c}.{f}".strip(".") or str(hit.get("file", "") or "?")


def run_message_catalog(
    repo: Path,
    *,
    code_scan: dict | None = None,
    fingerprint: dict | None = None,
    graph_analysis: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 2 — build the typed cross-chain message catalog with delivery semantics.

    Deterministic. Consumes ``cross-chain-code-scan.json`` (or runs the scan when
    not supplied). Writes ``message-catalog.json`` when *output_dir* is given.
    """
    if code_scan is None:
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            scan_cross_chain_code,
        )

        code_scan = scan_cross_chain_code(
            Path(repo), fingerprint=fingerprint, graph_analysis=graph_analysis,
        ).to_dict()

    patterns = code_scan.get("messagePatterns") or []
    features = {
        str(f.get("feature", "") or "")
        for f in (code_scan.get("oappFeatures") or [])
        if isinstance(f, dict)
    }
    bug_cats = {
        str(b.get("category", "") or "")
        for b in (code_scan.get("bugCandidates") or [])
        if isinstance(b, dict)
    }

    sends = [p for p in patterns if isinstance(p, dict) and p.get("pattern") == "send"]
    receives = [
        p for p in patterns
        if isinstance(p, dict) and p.get("pattern") in ("receive", "decode")
    ]
    encodes = [p for p in patterns if isinstance(p, dict) and p.get("pattern") == "encode"]

    # Delivery semantics are protocol-level signals (which passes fired), applied
    # to every edge — a wrong assumption here is what turns a real bug into a miss.
    ordered = "hasOrderedNonce" in features
    has_nonce_guid = any(
        isinstance(p, dict) and p.get("pattern") in ("nonce-check", "guid-check")
        for p in patterns
    )
    replay_protected = has_nonce_guid and not (
        {"missing-nonce-check", "no-replay-protection"} & bug_cats
    )
    has_verify = any(
        isinstance(p, dict) and p.get("pattern") == "verify" for p in patterns
    )
    peer_auth = has_verify and "missing-peer-check" not in bug_cats
    failable = (
        "hasRetryMechanism" in features
        or any(isinstance(p, dict) and p.get("pattern") == "retry" for p in patterns)
        or True  # cross-chain messages are failable unless proven atomic
    )

    # Best-effort payload shape: the nearest encode site (same file as the send).
    def _payload_for(send: dict) -> str:
        sf = send.get("file")
        near = [e for e in encodes if e.get("file") == sf]
        if near:
            return str(near[0].get("snippet", "") or "")[:80] or "encoded"
        return "opaque"

    edges: list[MessageEdge] = []
    cross_instance_sends: list[str] = []
    for send in sends:
        src = _qual(send)
        if receives:
            for recv in receives:
                edges.append(MessageEdge(
                    id=f"MSG-{len(edges) + 1:03d}",
                    srcContract=str(send.get("contract", "") or ""),
                    srcFunction=str(send.get("function", "") or ""),
                    srcFile=str(send.get("file", "") or ""),
                    srcLine=int(send.get("line", 0) or 0),
                    dstContract=str(recv.get("contract", "") or ""),
                    dstHandler=str(recv.get("function", "") or ""),
                    dstFile=str(recv.get("file", "") or ""),
                    dstLine=int(recv.get("line", 0) or 0),
                    payloadShape=_payload_for(send),
                    ordered=ordered,
                    replayProtected=replay_protected,
                    peerAuthenticated=peer_auth,
                    failable=failable,
                    notes="",
                ))
        else:
            # A send with no local receive handler is delivered to another
            # instance — the cross-instance edge a single-contract view misses.
            cross_instance_sends.append(src)
            edges.append(MessageEdge(
                id=f"MSG-{len(edges) + 1:03d}",
                srcContract=str(send.get("contract", "") or ""),
                srcFunction=str(send.get("function", "") or ""),
                srcFile=str(send.get("file", "") or ""),
                srcLine=int(send.get("line", 0) or 0),
                dstContract="(other instance)",
                dstHandler="(remote handler)",
                payloadShape=_payload_for(send),
                ordered=ordered,
                replayProtected=replay_protected,
                peerAuthenticated=peer_auth,
                failable=failable,
                notes="no local receive handler — delivered to a remote instance",
            ))

    note = (
        f"{len(edges)} message edge(s) from {len(sends)} send / "
        f"{len(receives)} receive site(s); "
        f"ordered={ordered} replayProtected={replay_protected} "
        f"peerAuth={peer_auth}"
        if edges else "no cross-chain message patterns found"
    )
    _log(note)
    result = MessageCatalog(
        status="run",
        edges=edges,
        sendSites=len(sends),
        receiveSites=len(receives),
        crossInstanceSends=cross_instance_sends,
        notes=note,
    )
    if output_dir is not None:
        out = output_dir / "message-catalog.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


# ── cross-instance invariants ────────────────────────────────────────────────
#
# Each family is a template with an expression over the instance set. They are
# emitted only when the target actually spans ≥2 instances (a same-address group
# or a cross-chain message catalog), so a single-chain target gets none.

_INVARIANT_FAMILIES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "conservation",
        "No value is created or destroyed across instances: the sum of a "
        "value-bearing quantity across all chains stays within its solvency bound.",
        "Σ_i instance[i].totalBorrows <= Σ_i instance[i].totalCollateral",
        ("H-3", "H-6", "H-20", "H-21", "H-23"),
    ),
    (
        "valuation-coherence",
        "Each instance values assets with the RIGHT chain's rate / token / "
        "decimals — a cross-chain op must not price with the local exchange rate "
        "or decimals when the value originated on another chain.",
        "seizeValue(chainA) == seizeValue_using(rate[chainA], decimals[chainA])",
        ("H-4", "H-5", "H-11", "H-14", "H-19", "H-22"),
    ),
    (
        "ordering-atomicity",
        "State that gates an action is updated BEFORE the action / distribution: "
        "lock-before-act and state-update-before-distribute hold even under "
        "message reorder.",
        "applied(lock) => happensBefore(lock.set, guarded.action)",
        ("H-15", "H-16", "H-20", "H-21"),
    ),
    (
        "round-trip-mirror",
        "A message and its acknowledgement mirror: a repay/withdraw on the "
        "destination reflects exactly on the source instance's books, with no "
        "drift after a full round trip.",
        "afterRoundTrip(instance[src].debt) == beforeRoundTrip(instance[src].debt) - repaid",
        ("H-16", "H-18", "H-24"),
    ),
    (
        "message-liveness",
        "No channel is permanently stuck: a failed / blocked message is handled "
        "(retried or cleared) and cannot wedge the pair.",
        "eventually(delivered(msg) || cleared(msg))",
        ("H-8",),
    ),
)


def _instance_count(deployment_set: dict | None, message_catalog: dict | None) -> int:
    """How many instances the target spans (chains in the same-address map, or a
    cross-chain message surface)."""
    n = 0
    for g in (deployment_set or {}).get("sameAddressMap") or []:
        if isinstance(g, dict):
            n = max(n, len(g.get("chains") or []))
    chains = deployment_set or {}
    n = max(n, len([c for c in (chains.get("chains") or []) if isinstance(c, dict)]))
    if (message_catalog or {}).get("edges"):
        n = max(n, 2)  # a message surface implies ≥2 instances
    return n


def run_cross_instance_invariants(
    repo: Path,
    *,
    deployment_set: dict | None = None,
    message_catalog: dict | None = None,
    value_flow: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 2 — emit the cross-instance invariant schemas for a multi-instance target.

    Deterministic. Emits nothing for a single-instance target (no cross-instance
    surface). Writes ``cross-instance-invariants.json`` when *output_dir* is given.
    """
    n = _instance_count(deployment_set, message_catalog)
    msg_ids = [
        str(e.get("id", "") or "")
        for e in (message_catalog or {}).get("edges") or []
        if isinstance(e, dict)
    ]
    scope_chains = sorted({
        c
        for g in (deployment_set or {}).get("sameAddressMap") or []
        if isinstance(g, dict)
        for c in (g.get("chains") or [])
    })

    invariants: list[CrossInstanceInvariant] = []
    if n >= 2:
        for idx, (family, desc, expr, covers) in enumerate(_INVARIANT_FAMILIES, 1):
            # message-liveness only applies when there is a message surface.
            if family in ("message-liveness", "round-trip-mirror") and not msg_ids:
                continue
            invariants.append(CrossInstanceInvariant(
                id=f"XI-{idx:03d}",
                family=family,
                description=desc,
                expression=expr,
                scope=scope_chains,
                relatedMessages=msg_ids if family in (
                    "ordering-atomicity", "round-trip-mirror", "message-liveness",
                ) else [],
                coversExamples=list(covers),
                confidence="",
                tested=False,
            ))

    note = (
        f"{len(invariants)} cross-instance invariant(s) across {n} instance(s)"
        if invariants else
        f"target spans {n} instance(s) — no cross-instance invariants "
        f"(single-instance or no multi-chain surface detected)"
    )
    _log(note)
    result = CrossInstanceInvariants(
        status="run",
        instanceCount=n,
        invariants=invariants,
        notes=note,
    )
    if output_dir is not None:
        out = output_dir / "cross-instance-invariants.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()
