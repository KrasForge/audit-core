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


def _is_local_handler(send: dict, recv: dict) -> bool:
    """Whether *recv* can handle the message *send* emits, in the same module.

    Pairing is per *send*, not repo-global: a ``send`` in ``Router.sol`` is not
    delivered to a handler declared in ``OApp.sol`` merely because both exist
    somewhere in the repo. Contract identity decides when both hits carry one,
    otherwise the file does. (#2504)
    """
    sc = str(send.get("contract", "") or "")
    rc = str(recv.get("contract", "") or "")
    if sc and rc:
        return sc == rc
    sf = str(send.get("file", "") or "")
    rf = str(recv.get("file", "") or "")
    return bool(sf) and sf == rf


#: Fingerprint categories whose whole purpose is moving messages across a
#: trust domain. Zero message edges on one of these is a detector gap.
_CROSS_CHAIN_CATEGORIES = ("bridge", "cross-chain", "messaging", "omnichain")


def _is_cross_chain_target(fingerprint: dict | None) -> bool:
    """Whether the fingerprint says this target is a bridge / messaging system."""
    fp = fingerprint or {}
    blob = " ".join(
        str(fp.get(k) or "") for k in ("category", "protocolCategory", "protocol")
    ).lower()
    return any(c in blob for c in _CROSS_CHAIN_CATEGORIES)


# ── typed per-edge delivery semantics (#3858) ─────────────────────────────
#
# The four delivery flags are protocol-level signals applied to every edge, so
# a replay bug on the one edge that skips the nonce check hides behind the
# protocol-wide `replayProtected`, and `failable` is hard True (#2556). With
# the model on, each edge is asked about from its own send and receive bodies.
# A protection the model is unsure of reads False, never True: an unmeasured
# edge must not read as protected. `failable` reads True when unsure, the
# conservative transport default.

_EDGE_FLAGS: dict[str, str] = {
    "ordered": (
        "Does the receive side enforce in-order delivery of this message (an "
        "ordered nonce checked against the next expected value)?"),
    "replayProtected": (
        "Does the receive side reject a second delivery of the same message "
        "(a nonce, guid or hash recorded and checked before processing)?"),
    "peerAuthenticated": (
        "Does the receive side check that the message came from the trusted "
        "peer or endpoint on the source chain?"),
    "failable": (
        "Can this message fail on the destination (revert, run out of gas, be "
        "blocked) once it has been sent?"),
}
_PROTECTIONS = ("ordered", "replayProtected", "peerAuthenticated")
_CHECK_PATTERNS = ("nonce-check", "guid-check", "verify", "retry")


def jev_edge_semantics(edges: list[MessageEdge], patterns: list,
                       receives: list, repo: Path,
                       output_dir: Path | None) -> None:
    """Answer the delivery flags per edge, in place. A no-op with the model off."""
    from audit_core import jev
    from audit_core.jev import Choice, Noul
    from audit_core.jev_state import function_state

    if not jev.enabled() or not edges:
        return
    handlers = sorted({_qual(r) for r in receives} | {"(remote handler)"})[:255]
    reqs: list[tuple] = []
    live: list[MessageEdge] = []
    for e in edges:
        state: dict = {"edge": {k: getattr(e, k) for k in (
            "srcContract", "srcFunction", "dstContract", "dstHandler", "payloadShape")}}
        for side, f, line in (("send", e.srcFile, e.srcLine), ("receive", e.dstFile, e.dstLine)):
            if f and line:
                s = function_state(repo, f, line)
                if "function" in s:
                    state[side] = {"function": s["function"], "contract": s.get("contract", "")}
        if "send" not in state and "receive" not in state:
            continue
        state["checkSites"] = [
            {k: p.get(k) for k in ("pattern", "file", "line", "snippet")}
            for p in patterns if isinstance(p, dict) and p.get("pattern") in _CHECK_PATTERNS
            and p.get("file") in (e.srcFile, e.dstFile)][:20]
        qs: dict = {k: Noul(v) for k, v in _EDGE_FLAGS.items()}
        if len(handlers) > 1:
            qs["handler"] = Choice.of(
                "Which handler receives the message this send emits?", handlers)
        live.append(e)
        reqs.append((state, qs, f"p2_threat_modeling/message-catalog.json#edges[{e.id}]"))
    for e, r in zip(live, jev.ask_many(reqs, output_dir=output_dir, phase="p2")):
        if not r:
            continue
        for flag in _EDGE_FLAGS:
            a = r.get(flag)
            if a is None:
                continue
            state = jev.noul_state(a)
            old = getattr(e, flag)
            e.jev[flag] = a.record(state=state, heuristicValue=old)
            if state == "unknown":
                setattr(e, flag, flag not in _PROTECTIONS)
            else:
                setattr(e, flag, state == "yes")
        h = r.get("handler")
        if h is not None:
            e.jev["handler"] = h.record(
                heuristicValue=f"{e.dstContract}.{e.dstHandler}".strip("."))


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
    # Only a `receive` hit is a message *handler*. A bare `decode` hit is an
    # `abi.decode` anywhere in the repo — a codec/parse helper included — so
    # admitting it into the handler set paired every send with every payload
    # parser in the tree and reported `Lib.parse` as a cross-chain destination.
    # (#2504)
    receives = [
        p for p in patterns if isinstance(p, dict) and p.get("pattern") == "receive"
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
    # A cross-chain message is failable unless proven atomic: asynchronous
    # delivery can revert, run out of gas or be censored regardless of what the
    # source contract does, so this is a property of the transport, not of the
    # code. The flag used to be a disjunction ending in `or True`, which made
    # the two retry probes dead code *and* discarded the retry evidence the
    # scan computed (#2556). The conservative default stands — but the retry
    # evidence now travels on the edge notes, so a consumer deciding whether to
    # model a stuck-message / liveness scenario can still read it.
    failable = True
    has_retry = "hasRetryMechanism" in features or any(
        isinstance(p, dict) and p.get("pattern") == "retry" for p in patterns
    )
    retry_note = (
        "retry/recovery path detected: a failed message can be re-driven locally"
        if has_retry else
        "no retry/recovery path detected: a failed message may wedge the channel"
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
    # (src site, dst contract+handler) pairs already emitted. Two receive hits
    # in one handler — a `_lzReceive` matched on its header and again on a
    # keyword inside its body — described the same edge twice. (#2504)
    seen: set[tuple] = set()
    for send in sends:
        src = _qual(send)
        src_key = (
            str(send.get("contract", "") or ""),
            str(send.get("function", "") or ""),
            str(send.get("file", "") or ""),
            int(send.get("line", 0) or 0),
        )
        # Handlers reachable from THIS send, not every handler in the repo.
        local = [r for r in receives if _is_local_handler(send, r)]
        if local:
            for recv in local:
                key = (*src_key, str(recv.get("contract", "") or ""),
                       str(recv.get("function", "") or ""))
                if key in seen:
                    continue
                seen.add(key)
                edges.append(MessageEdge(
                    id=f"MSG-{len(edges) + 1:03d}",
                    srcContract=src_key[0],
                    srcFunction=src_key[1],
                    srcFile=src_key[2],
                    srcLine=src_key[3],
                    dstContract=str(recv.get("contract", "") or ""),
                    dstHandler=str(recv.get("function", "") or ""),
                    dstFile=str(recv.get("file", "") or ""),
                    dstLine=int(recv.get("line", 0) or 0),
                    payloadShape=_payload_for(send),
                    ordered=ordered,
                    replayProtected=replay_protected,
                    peerAuthenticated=peer_auth,
                    failable=failable,
                    notes=retry_note,
                ))
        else:
            # A send with no local receive handler is delivered to another
            # instance — the cross-instance edge a single-contract view misses.
            # This is decided per send against the *filtered* candidate list, so
            # a send in a module with no handler of its own stays cross-instance
            # even when some other module in the repo receives. (#2504)
            cross_instance_sends.append(src)
            edges.append(MessageEdge(
                id=f"MSG-{len(edges) + 1:03d}",
                srcContract=src_key[0],
                srcFunction=src_key[1],
                srcFile=src_key[2],
                srcLine=src_key[3],
                dstContract="(other instance)",
                dstHandler="(remote handler)",
                payloadShape=_payload_for(send),
                ordered=ordered,
                replayProtected=replay_protected,
                peerAuthenticated=peer_auth,
                failable=failable,
                notes=(
                    "no local receive handler: delivered to a remote instance; "
                    + retry_note
                ),
            ))

    jev_edge_semantics(edges, patterns, receives, Path(repo), output_dir)

    note = (
        f"{len(edges)} message edge(s) from {len(sends)} send / "
        f"{len(receives)} receive site(s), "
        f"{len(cross_instance_sends)} of them cross-instance; "
        f"ordered={ordered} replayProtected={replay_protected} "
        f"peerAuth={peer_auth} retryPath={has_retry}"
        if edges else "no cross-chain message patterns found"
    )
    # A bridge with no message edges is a contradiction, not a finding. The
    # detectors key on vendor SDK names, so a protocol with its own message
    # format matched nothing and the catalogue read as "this target sends no
    # cross-chain messages" for a contract that does nothing else. (#3313)
    if not edges and _is_cross_chain_target(fingerprint):
        note += (
            ". WARNING: the fingerprint classifies this target as cross-chain, "
            "so zero message edges is a detector gap, not a property of the "
            "code. Its message format is not one the pattern set recognises. "
            "UNKNOWN, not clean"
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
        "Σ_i instance[i].{ledger} <= Σ_i instance[i].{backing}",
        ("H-3", "H-6", "H-20", "H-21", "H-23"),
    ),
    (
        "valuation-coherence",
        "Each instance values assets with the RIGHT chain's rate / token / "
        "decimals. A cross-chain op must not price with the local exchange rate "
        "or decimals when the value originated on another chain.",
        "value(op, chainA) == value_using(rate[chainA], decimals[chainA])",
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
        "afterRoundTrip(instance[src].{ledger}) == "
        "beforeRoundTrip(instance[src].{ledger}) - applied",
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


def _value_holding_state(repo: Path) -> list[str]:
    """The target's own value-holding state-variable names, for template binding.

    Reuses the type-selected survey set (#3306) rather than any protocol-shape
    guess, so it works on a bridge as well as a vault. Returns ``[]`` when
    nothing can be read, which leaves the templates explicitly un-instantiated
    rather than silently wrong. (#3306)
    """
    from audit_core.phases.p3_automated_triage.stuck_value_scan import (
        value_holding_names,
    )
    from audit_core.sol_scope import in_scope_sol_files

    names: list[str] = []
    for _rel, _text, found in _value_holding_by_file(repo):
        for n in found:
            if n not in names:
                names.append(n)
    return names


def _value_holding_by_file(repo: Path) -> list[tuple[str, str, list[str]]]:
    """``(relpath, text, value-holding names)`` per in-scope file, in walk order.

    The per-contract view of :func:`_value_holding_state`, which the typed
    ledger Choice needs: it ranges over one contract's candidates. (#3862)
    """
    from audit_core.phases.p3_automated_triage.stuck_value_scan import (
        value_holding_names,
    )
    from audit_core.sol_scope import in_scope_sol_files

    root = Path(repo)  # callers pass either a Path or a str
    out: list[tuple[str, str, list[str]]] = []
    try:
        rels = in_scope_sol_files(root, None)
    except OSError:
        return []
    for rel in rels:
        try:
            text = (root / rel).read_text(errors="replace")
        except OSError:
            continue
        found = list(value_holding_names(text))
        if found:
            out.append((str(rel), text, found))
    return out


_NO_BACKING = "none"


def ask_ledger_binding(repo: Path, output_dir: Path | None):
    """``(JevResult, candidates)`` for the contract the positional pick binds in.

    Two Choices in one request over that contract's value-holding state:
    which variable is the ledger, and which is the backing it must stay
    covered by. State: the contract's skeleton and the bodies of the
    functions that write a candidate. ``(None, [])`` with the model off.
    (#3862)
    """
    import re

    from audit_core import jev
    from audit_core.jev import Choice
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.source_bodies import function_body

    if not jev.enabled():
        return None, []
    per_file = _value_holding_by_file(repo)
    if not per_file:
        return None, []
    rel, text, names = per_file[0]
    writers: dict[str, str] = {}
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", text):
        body = function_body(text, m.group(1)) or ""
        if any(re.search(rf"\b{re.escape(n)}\b[^;=]*[-+*/]?=(?!=)", body) for n in names):
            writers[m.group(1)] = body
        if len(writers) >= 8:
            break
    state = {"file": rel, "skeleton": skeletonize_solidity(text).strip(),
             "writers": writers, "candidates": names}
    qs = {
        "ledger": Choice.of(
            "Which state variable is the ledger: the record of what users are "
            "owed or hold, that must never exceed what backs it?", names[:255]),
        "backing": Choice.of(
            "Which state variable is the backing or reserve the ledger must "
            "stay covered by?", [*names[:254], _NO_BACKING]),
    }
    r = jev.ask(state, qs, output_dir=output_dir, phase="p2",
                consumer="p2_threat_modeling/cross-instance-invariants.json#binding")
    return (r if r else None), names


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

    # Bind the ``<ledger>`` placeholder to the target's real value-holding state.
    # The families used to ship pre-filled with another protocol's identifiers
    # (`totalBorrows`, `totalCollateral`, `seizeValue`, `debt`), so on a target
    # with none of those members the artefact named state that does not exist
    # while *looking* instantiated — worse than empty, because a reader cannot
    # tell a derived property from boilerplate. (#3306)
    ledgers = _value_holding_state(repo)
    ledger = ledgers[0] if ledgers else ""
    # The positional pick binds whichever mapping was declared first. With the
    # model on, two Choices over that contract's candidates pick the ledger
    # and its backing; a confident answer overrides, the positional pick is
    # kept as heuristicValue, and the template text is not touched. (#3862)
    backing = f"backingOf({ledger})" if ledger else ""
    binding: dict = {}
    if n >= 2 and ledger:
        answers, candidates = ask_ledger_binding(Path(repo), output_dir)
        if answers:
            from audit_core import jev

            a = answers.get("ledger")
            if a is not None:
                binding["ledger"] = a.record(heuristicValue=ledger)
                if jev.choice_label(a) in candidates:
                    ledger = jev.choice_label(a)
                    backing = f"backingOf({ledger})"
            b = answers.get("backing")
            if b is not None:
                binding["backing"] = b.record(heuristicValue=backing)
                if jev.choice_label(b) in candidates and jev.choice_label(b) != ledger:
                    backing = jev.choice_label(b)

    invariants: list[CrossInstanceInvariant] = []
    if n >= 2:
        for idx, (family, desc, expr, covers) in enumerate(_INVARIANT_FAMILIES, 1):
            # message-liveness only applies when there is a message surface.
            if family in ("message-liveness", "round-trip-mirror") and not msg_ids:
                continue
            # Instantiate against the target's own state where we can; otherwise
            # leave the placeholder visible and say so, so no consumer mistakes
            # an un-bound template for a derived property. (#3306)
            parameterised = "{ledger}" in expr or "{backing}" in expr
            if parameterised and ledger:
                bound = (expr.replace("{ledger}", ledger)
                             .replace("{backing}", backing))
                conf = f"bound to target state: {ledger}"
            elif parameterised:
                bound = expr
                conf = ("template: no value-holding state found to bind; "
                        "instantiate before checking")
            else:
                # Not parameterised by state at all: a structural schema the p5
                # two-instance harness must still be wired to concrete calls.
                bound = expr
                conf = "schema: not parameterised by state; wire in the harness"
            invariants.append(CrossInstanceInvariant(
                id=f"XI-{idx:03d}",
                family=family,
                description=desc,
                expression=bound,
                scope=scope_chains,
                relatedMessages=msg_ids if family in (
                    "ordering-atomicity", "round-trip-mirror", "message-liveness",
                ) else [],
                coversExamples=list(covers),
                confidence=conf,
                tested=False,
                jev=dict(binding) if parameterised and ledger else {},
            ))

    note = (
        f"{len(invariants)} cross-instance invariant(s) across {n} instance(s)"
        if invariants else
        f"target spans {n} instance(s): no cross-instance invariants "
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
