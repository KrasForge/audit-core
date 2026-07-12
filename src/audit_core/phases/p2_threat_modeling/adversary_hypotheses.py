"""Phase 2.1.7 — Adversary-hypothesis elicitation.

Decision-support / hypothesis-generation, **not a verdict**. Closes the "did we
even think of this attack" gap for the class-22 rows that resist a closed-form
inequality: collusion / cartel (22.3), sybil incentive gaming (22.6), and
principal-agent extraction (22.8). (Auction / mechanism gaming — 22.9 — is
handled separately by the equilibrium solver and is *not* covered here.)

Off the Phase-2.1.7 adversary taxonomy: given the extracted actors, roles, and
payoffs (``actors.json`` / ``threat-model.json`` / ``fingerprint.json``), the
pass enumerates candidate deviation strategies for each applicable lens, ranks
them by ``plausibility × estimated profit``, and emits the top-k as **structured
hypotheses** that route into manual review (the 4.5 economic / game-theoretic
lane) and, where they carry a quantifiable profit estimate, hand off to the
profitability ledger / incentive-simulation harness.

The LLM enrichment step is gated behind the ``--llm`` flag (2.1.4 style). With
no LLM configured the pass degrades to a deterministic, taxonomy-driven
checklist skeleton — one hypothesis stub per applicable lens/actor, never empty
— so the suite runs green with no API. A protocol with a single trusted actor
and no multi-party / permissionless surface correctly surfaces nothing for the
collusion and sybil lenses (there is no coalition or identity to game).

Coverage here = a surfaced hypothesis plus a review pointer, never a green
proof. Offline and deterministic in the skeleton path: no paid API, no RNG.

→ emits ``adversary-hypotheses.json``
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import AdversaryHypotheses, AdversaryHypothesis
from audit_core.runner import log, save_raw

PHASE = "2.1.7"

# Lens → (bugClass, review lane pointer). 22.9 is deliberately absent; the
# equilibrium solver owns it.
_LENS_BUGCLASS: dict[str, str] = {
    "collusion": "22.3",
    "sybil": "22.6",
    "principal-agent": "22.8",
}
_LENS_LANE: dict[str, str] = {
    "collusion": "economic-game-theoretic",
    "sybil": "economic-game-theoretic",
    "principal-agent": "privileged-actor-abuse",
}

# Role markers that make an actor a plausible *agent* (acts on principals'
# behalf / holds discretionary power over their funds).
_AGENT_ROLE_MARKERS: tuple[str, ...] = (
    "admin", "owner", "operator", "keeper", "manager", "relayer", "sequencer",
    "guardian", "governance", "governor", "curator", "strategist", "solver",
    "validator", "proposer", "executor", "multisig", "council", "treasurer",
)
# Trust levels that read as privileged (an agent).
_PRIVILEGED_TRUST: frozenset[str] = frozenset(
    {"trusted", "semi-trusted", "semi trusted", "privileged", "admin", "high"}
)
# Trust levels that read as an open / permissionless identity (a sybil vector).
_PERMISSIONLESS_TRUST: frozenset[str] = frozenset(
    {"", "untrusted", "external", "anonymous", "permissionless", "public", "low"}
)
# Name / type markers of an open participant anyone can become (a sybil vector).
_PERMISSIONLESS_MARKERS: tuple[str, ...] = (
    "user", "depositor", "trader", "lp", "holder", "staker", "participant",
    "anyone", "permissionless", "borrower", "liquidator", "voter", "farmer",
    "minter", "claimant", "referrer",
)
# value-flow / power markers that make sybil *worth it* (per-identity payout).
_SYBIL_GAIN_MARKERS: tuple[str, ...] = (
    "vote", "reward", "claim", "mint", "referr", "airdrop", "quota", "boost",
    "gauge", "allocation", "whitelist", "points", "emission", "quorum",
)
# category / role markers of a corruptible trusted set (raises collusion profit).
_TRUSTED_SET_MARKERS: tuple[str, ...] = (
    "governance", "oracle", "bridge", "validator", "multisig", "committee",
    "council", "dvn", "relayer", "sequencer", "operator", "quorum",
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _clamp(x: float) -> float:
    return round(max(0.0, min(1.0, x)), 4)


def _slug(text: str) -> str:
    keep = [c if c.isalnum() else "-" for c in text.lower().strip()]
    return "".join(keep).strip("-") or "actor"


# ── actor classification ─────────────────────────────────────────────────────

def _name(a: dict) -> str:
    return str(a.get("name", "")).strip()


def _trust(a: dict) -> str:
    return str(a.get("trustLevel", "")).strip().lower()


def _powers(a: dict) -> list[str]:
    return [str(p).lower() for p in (a.get("powers") or [])]


def _haystack(a: dict) -> str:
    return f"{_name(a).lower()} {str(a.get('type', '')).strip().lower()}"


def _is_agent(a: dict) -> bool:
    """An actor that holds discretionary power over principals' funds/decisions."""
    if _trust(a) in _PRIVILEGED_TRUST and _trust(a) != "":
        return True
    hay = _haystack(a)
    return any(m in hay for m in _AGENT_ROLE_MARKERS)


def _is_permissionless(a: dict) -> bool:
    """An identity anyone can cheaply spin up (a sybil vector)."""
    hay = _haystack(a)
    if any(m in hay for m in _PERMISSIONLESS_MARKERS):
        return True
    if _is_agent(a):
        return False
    return _trust(a) in _PERMISSIONLESS_TRUST


# ── signal extraction ────────────────────────────────────────────────────────

def _leaf_text(node: object) -> str:
    """Concatenate string/number *values* (not keys) of a nested structure."""
    out: list[str] = []

    def _walk(n: object) -> None:
        if isinstance(n, dict):
            for v in n.values():
                _walk(v)
        elif isinstance(n, (list, tuple)):
            for v in n:
                _walk(v)
        elif isinstance(n, bool):
            pass
        elif isinstance(n, (str, int, float)):
            out.append(str(n))

    _walk(node)
    return " ".join(out).lower()


def _has_custody(value_flow: dict | None) -> bool:
    custody = (value_flow or {}).get("valueCustody") or {}
    if isinstance(custody, dict):
        return bool(custody.get("direct"))
    return False


# ── deterministic taxonomy skeleton ──────────────────────────────────────────

def _collusion_hypotheses(
    actors: list[dict], signals: dict[str, object],
) -> list[AdversaryHypothesis]:
    """22.3 — a coalition of >=2 acting parties coordinates to extract value.

    Requires a genuine multi-party surface; a lone actor cannot form a cartel.
    """
    parties = [a for a in actors if _name(a)]
    if len(parties) < 2:
        return []
    names = [_name(a) for a in parties]
    trusted_set = bool(signals["trustedSet"])
    custody = bool(signals["custody"])
    est = _clamp(0.5 + (0.25 if custody else 0.0) + (0.1 if trusted_set else 0.0))
    out: list[AdversaryHypothesis] = []
    for a in parties:
        who = _name(a)
        others = [n for n in names if n != who]
        plaus = _clamp(0.55 + (0.12 if trusted_set else 0.0)
                       - 0.04 * max(0, len(parties) - 2))
        out.append(AdversaryHypothesis(
            id=f"adv-22.3-{_slug(who)}",
            lens="collusion",
            bugClass="22.3",
            actors=[who, *others],
            strategy=(
                f"{who} coordinates off-protocol with {', '.join(others)} to "
                "act in lockstep (share MEV/ordering, split extracted value, or "
                "collectively meet a threshold) so the group's payoff beats "
                "honest independent participation"
            ),
            preconditions=[
                "two or more parties can coordinate off-chain (no in-protocol constraint prevents it)",
                "a shared value surface exists that a coalition moves more than any single actor",
                "no anti-collusion mechanism (commit-reveal, randomised assignment, slashing) binds the group",
            ],
            estProfit=est,
            plausibility=plaus,
            score=_clamp(est * plaus),
            reviewRef=_review_ref("collusion", f"adv-22.3-{_slug(who)}", est),
            rationale=(
                "class-22.3 cartel/collusion: a coalition's coordinated best "
                "response can dominate honest play where the mechanism assumes "
                "independent actors"
            ),
        ))
    return out


def _sybil_hypotheses(
    actors: list[dict], signals: dict[str, object],
) -> list[AdversaryHypothesis]:
    """22.6 — one entity spins up many cheap identities to game a per-identity payout."""
    vectors = [a for a in actors if _name(a) and _is_permissionless(a)]
    if not vectors:
        return []
    gain = bool(signals["sybilGain"])
    custody = bool(signals["custody"])
    est = _clamp(0.4 + (0.25 if gain else 0.0) + (0.1 if custody else 0.0))
    out: list[AdversaryHypothesis] = []
    for a in vectors:
        who = _name(a)
        plaus = _clamp(0.6 + (0.15 if gain else 0.0))
        out.append(AdversaryHypothesis(
            id=f"adv-22.6-{_slug(who)}",
            lens="sybil",
            bugClass="22.6",
            actors=[who],
            strategy=(
                f"a single entity registers N independent '{who}' identities to "
                "multiply a per-identity payout (rewards, votes, airdrop/quota "
                "allocation, first-come limits) that assumes one-person-one-share"
            ),
            preconditions=[
                f"'{who}' is permissionless — creating another identity is near-free",
                "a per-identity benefit exists (reward share, vote weight, allocation cap, whitelist slot)",
                "no sybil resistance (proof-of-personhood, stake-weighting, quadratic cost) gates the benefit",
            ],
            estProfit=est,
            plausibility=plaus,
            score=_clamp(est * plaus),
            reviewRef=_review_ref("sybil", f"adv-22.6-{_slug(who)}", est),
            rationale=(
                "class-22.6 sybil: a one-identity-one-share assumption breaks "
                "when identities are cheap and the payout is per-identity"
            ),
        ))
    return out


def _principal_agent_hypotheses(
    actors: list[dict], signals: dict[str, object],
) -> list[AdversaryHypothesis]:
    """22.8 — a privileged agent extracts value at the principals' expense."""
    agents = [a for a in actors if _name(a) and _is_agent(a)]
    principals = [a for a in actors if _name(a) and not _is_agent(a)]
    has_principals = bool(principals) or bool(signals["custody"])
    if not agents or not has_principals:
        return []
    principal_label = ", ".join(_name(a) for a in principals) or "depositors/principals"
    custody = bool(signals["custody"])
    est = _clamp(0.45 + (0.3 if custody else 0.0))
    out: list[AdversaryHypothesis] = []
    for a in agents:
        who = _name(a)
        powers = _powers(a)
        power_note = f" (via {', '.join(powers[:3])})" if powers else ""
        plaus = _clamp(0.55 + (0.15 if custody else 0.0)
                       + (0.1 if powers else 0.0))
        out.append(AdversaryHypothesis(
            id=f"adv-22.8-{_slug(who)}",
            lens="principal-agent",
            bugClass="22.8",
            actors=[who, principal_label],
            strategy=(
                f"{who} uses its delegated authority{power_note} to extract value "
                f"from {principal_label} — self-dealing fee/parameter changes, "
                "front-running its own privileged actions, or steering flow to a "
                "related party — while staying within the letter of its role"
            ),
            preconditions=[
                f"{who} holds discretionary power over principals' funds or terms",
                "the agent's incentive is not aligned with the principals (no fee cap, clawback, or bonded stake)",
                "principals cannot cheaply monitor or exit before the extraction settles",
            ],
            estProfit=est,
            plausibility=plaus,
            score=_clamp(est * plaus),
            reviewRef=_review_ref("principal-agent", f"adv-22.8-{_slug(who)}", est),
            rationale=(
                "class-22.8 principal-agent: a discretionary role can extract "
                "rent from the principals it is meant to serve"
            ),
        ))
    return out


# ── review / hand-off routing ────────────────────────────────────────────────

# A hypothesis whose profit estimate clears this bar is additionally flagged for
# the profitability ledger / incentive-simulation harness (quantifiable path).
_QUANTIFIABLE_THRESHOLD = 0.6


def _review_ref(lens: str, hid: str, est_profit: float) -> str:
    """Routing pointer into the 4.5 manual review lane.

    Where the profit estimate is quantifiable, the pointer also tags the
    profitability-ledger / incentive-simulation hand-off so a reviewer knows the
    hypothesis can be priced, not only argued.
    """
    lane = _LENS_LANE.get(lens, "economic-game-theoretic")
    ref = f"P4C:{lane}/{hid}"
    if est_profit >= _QUANTIFIABLE_THRESHOLD:
        ref += " handoff=profitability-ledger,incentive-sim"
    return ref


# ── LLM enrichment (gated behind --llm) ──────────────────────────────────────

_ENRICH_SYSTEM = """\
You are a smart-contract mechanism-design adversary. Given a protocol's actors, \
roles, payoffs, and a deterministic skeleton of candidate deviation strategies, \
enrich and expand the adversary hypotheses for exactly three lenses:
  - collusion / cartel (bug class 22.3)
  - sybil / identity multiplication (bug class 22.6)
  - principal-agent extraction (bug class 22.8)
Do NOT produce hypotheses for auction / mechanism gaming (22.9) — it is handled \
elsewhere. For each hypothesis make the strategy concrete to THIS protocol, list \
the preconditions that must all hold, and give calibrated estimates in [0,1] for \
estProfit (fraction of at-risk value extractable) and plausibility (how likely \
the preconditions hold). Return a JSON object with one array, "hypotheses"; each \
element has: "lens" (collusion|sybil|principal-agent), "bugClass", "actors" \
(array of names), "strategy", "preconditions" (array), "estProfit" (number), \
"plausibility" (number), "rationale". No markdown fences.\
"""


def _enrich_with_llm(
    skeleton: list[AdversaryHypothesis],
    actors: dict,
    threat_model: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> list[AdversaryHypothesis]:
    """Ask the LLM to add concrete, protocol-specific hypotheses.

    Returns **only the new** entries (source="llm"); on any failure returns an
    empty list so the deterministic skeleton stands alone (graceful degradation).
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, keeping deterministic skeleton only")
        return []

    context = {
        "actors": actors.get("actors", []),
        "authModel": actors.get("authModel", ""),
        "category": fingerprint.get("category", ""),
        "topBugClasses": threat_model.get("topBugClasses", []),
        "skeleton": [
            {"lens": h.lens, "actors": h.actors, "strategy": h.strategy}
            for h in skeleton
        ],
    }
    user_prompt = (
        "## Protocol context\n\n```json\n"
        + json.dumps(context, indent=2)[:12000]
        + "\n```\n\nEnrich and expand the adversary hypotheses. Do not duplicate "
        "the skeleton verbatim; make each concrete to this protocol."
    )

    try:
        raw = complete_json(
            _ENRICH_SYSTEM,
            user_prompt,
            schema={
                "type": "object",
                "properties": {"hypotheses": {"type": "array", "items": {"type": "object"}}},
            },
            model=model_for_task("adversary_hypotheses"),
        )
    except RuntimeError as exc:
        _log(f"LLM adversary enrichment failed: {exc}")
        return []

    items = raw.get("hypotheses", []) if isinstance(raw, dict) else (
        raw if isinstance(raw, list) else []
    )
    out: list[AdversaryHypothesis] = []
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        lens = str(item.get("lens", "")).strip().lower()
        if lens not in _LENS_BUGCLASS:
            continue  # drop 22.9 or anything off-scope
        strategy = str(item.get("strategy", "")).strip()
        if not strategy:
            continue
        est = _coerce_unit(item.get("estProfit"))
        plaus = _coerce_unit(item.get("plausibility"))
        actor_names = [str(x) for x in (item.get("actors") or []) if str(x).strip()]
        hid = f"adv-{_LENS_BUGCLASS[lens]}-llm-{i + 1}"
        out.append(AdversaryHypothesis(
            id=hid,
            lens=lens,
            bugClass=_LENS_BUGCLASS[lens],
            actors=actor_names,
            strategy=strategy,
            preconditions=[str(p) for p in (item.get("preconditions") or []) if str(p).strip()],
            estProfit=est,
            plausibility=plaus,
            score=_clamp(est * plaus),
            reviewRef=_review_ref(lens, hid, est),
            rationale=str(item.get("rationale", "")).strip(),
            confidence="candidate",
            source="llm",
        ))
    save_raw(output_dir, "llm-adversary-hypotheses", json.dumps(raw, indent=2))
    _log(f"LLM enrichment added {len(out)} adversary hypotheses")
    return out


def _coerce_unit(value: object) -> float:
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return _clamp(float(value))
    return 0.0


# ── orchestrator ─────────────────────────────────────────────────────────────

def _rank_topk(
    hypotheses: list[AdversaryHypothesis], top_k: int, applicable: set[str],
) -> list[AdversaryHypothesis]:
    """Rank by score (plausibility × estProfit) desc and keep the top-k, while
    guaranteeing every applicable lens keeps at least its best-scoring stub."""
    ranked = sorted(
        hypotheses, key=lambda h: (h.score, h.estProfit, h.id), reverse=True,
    )
    if top_k <= 0 or len(ranked) <= top_k:
        return ranked
    kept = ranked[:top_k]
    kept_lenses = {h.lens for h in kept}
    for lens in applicable:
        if lens not in kept_lenses:
            best = next((h for h in ranked if h.lens == lens), None)
            if best is not None:
                kept.append(best)
    # Re-sort the (possibly augmented) survivors for a stable presentation order.
    return sorted(kept, key=lambda h: (h.score, h.estProfit, h.id), reverse=True)


def run_adversary_hypotheses(
    repo: Path,
    *,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    threat_model: dict | None = None,
    top_k: int = 12,
    llm: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Elicit adversary hypotheses for the collusion (22.3), sybil (22.6) and
    principal-agent (22.8) lenses off the extracted actors/roles/payoffs.

    Returns an ``AdversaryHypotheses`` dict. ``status`` is ``"run"`` when an
    actors artefact was supplied (the elicitation ran) and ``"planned"``
    otherwise. Auction / mechanism gaming (22.9) is intentionally excluded.
    """
    _log("starting adversary-hypothesis elicitation")
    fp = fingerprint or {}
    tm = threat_model or {}
    actor_list = [a for a in (actors or {}).get("actors", []) if isinstance(a, dict)]

    marker_text = " ".join((
        str(fp.get("category", "")).lower(),
        _leaf_text(value_flow),
        _leaf_text({"actors": actor_list}),
    ))
    signals: dict[str, object] = {
        "custody": _has_custody(value_flow),
        "sybilGain": any(m in marker_text for m in _SYBIL_GAIN_MARKERS),
        "trustedSet": any(m in marker_text for m in _TRUSTED_SET_MARKERS),
    }

    hypotheses: list[AdversaryHypothesis] = []
    hypotheses += _collusion_hypotheses(actor_list, signals)
    hypotheses += _sybil_hypotheses(actor_list, signals)
    hypotheses += _principal_agent_hypotheses(actor_list, signals)
    applicable = {h.lens for h in hypotheses}

    if llm:
        hypotheses += _enrich_with_llm(
            hypotheses, actors or {}, tm, fp, output_dir=output_dir,
        )

    hypotheses = _rank_topk(hypotheses, top_k, applicable)

    status = "run" if actors is not None else "planned"
    notes = (
        "Candidate adversary hypotheses for the 4.5 economic / game-theoretic "
        "review lane (collusion 22.3, sybil 22.6, principal-agent 22.8). "
        "Decision-support / hypothesis-generation, not a verdict — each entry is "
        "a 'check this', ranked by plausibility x estProfit, with a reviewRef "
        "into manual review. Quantifiable entries (estProfit high) additionally "
        "hand off to the profitability ledger / incentive-simulation harness. "
        "Auction / mechanism gaming (22.9) is handled by the equilibrium solver, "
        "not here. Without --llm this is the deterministic taxonomy skeleton."
    )
    result = AdversaryHypotheses(
        status=status,
        lensesEvaluated=len(applicable),
        topK=top_k,
        hypotheses=hypotheses,
        notes=notes,
    ).to_dict()

    lines = [
        "=== Phase 2.1.7 — Adversary-Hypothesis Elicitation ===",
        "",
        f"Status: {status}",
        f"Lenses evaluated: {len(applicable)} ({', '.join(sorted(applicable)) or 'none'})",
        f"Hypotheses surfaced: {len(hypotheses)} (top-{top_k})",
        "",
    ]
    for h in hypotheses:
        lines.append(
            f"  [{h.bugClass}] {h.lens}: {', '.join(h.actors)} — "
            f"score={h.score} (plaus={h.plausibility} x est={h.estProfit})"
        )
    save_raw(output_dir, "adversary-hypotheses", "\n".join(lines))

    _log(f"surfaced {len(hypotheses)} hypotheses across {len(applicable)} lenses")
    return result
