"""Typed-model (Jev) decisions for Phase 4 manual review, part A: 4.1-4.11. (#3716)

Phase 4 made eleven of its judgements with a substring, a keyword map or a
lexicographic sort: which review lanes run (4.1), whether a function is guarded
and by what (4.2), the work-queue order (4.3), which attack objectives apply to
a contract (4.4), whether a finding covers a risk cluster (4.5), the MEV surface
and its missing protection (4.6), a state variable's accounting role (4.7), the
cross-contract conservation / callback verdicts (4.8), whether a spec item is
enforced (4.9), a documented invariant's status (4.10) and a lifecycle state's
hazard (4.11). ``docs/jev-integration.md`` §3.4 lists each one with the issue
that admits its weakness.

This module holds the three things every consumer needs and nothing else:

* the **questions** (and the state builders where the state is not a single
  function: a target, a contract, a cluster, a flow);
* the **thresholds**, each a named constant that is a provisional default until
  it is measured on bugbench (§2.7);
* the **pure appliers** that fold an answer into a record: fill a blank,
  override a heuristic only above its threshold, keep the heuristic beside it as
  ``heuristicValue``, and stamp ``answer.provenance()``.

The asking itself happens in the phase shells (``run_automated_review_prep``,
``run_semi_automated_review``, ``run_business_logic_review``,
``run_lifecycle_review``), through :func:`session_for`, which returns ``None``
when the model is unavailable so a shell never even builds a state. That is how
a run without ``TYPESAFE_API_KEY`` stays byte-identical to one before the model
existed: no state is assembled, no question is asked, and every Jev-only record
field is dropped while unset (``models.P4_JEV_ONLY_FIELDS``).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import STATE_CAP_CHARS, Choice, JevAnswer, JevSession, Noul, Question, Score
from audit_core.jev_questions import REVIEW_LANES

PHASE = "p4"
P4_DIR = "p4_manual_review"

# ── thresholds ──────────────────────────────────────────────────────────────
#
# Every value below is a PROVISIONAL default until it is measured on bugbench
# (Web3Bugs) at τ ∈ {0.3, 0.5, 0.7}, the way docs/jev-integration.md §2.7
# requires before a model answer is trusted anywhere. They are named so the
# bench run can set them in one place.

#: 4.1: a lane the heuristic did not select is added only at this P(lane).
LANE_TAU = 0.7
#: 4.2: the guard-kind Choice is recorded as `unknown` below this confidence.
GUARD_KIND_TAU = jev.DEFAULT_CHOICE_CONFIDENCE
#: 4.2: an arbitrary caller reaches the state write at this P.
UNPRIVILEGED_REACH_TAU = 0.5
#: 4.4: an attack objective is relevant to a contract at this P.
OBJECTIVE_TAU = 0.5
#: 4.5: a finding covers a risk cluster at this P.
CLUSTER_COVER_TAU = 0.5
#: 4.6: a function is exposed to an MEV vector at this P.
MEV_VECTOR_TAU = 0.5
#: 4.6: the protection Choice is read below this confidence as `unknown`.
MEV_PROTECTION_TAU = jev.DEFAULT_CHOICE_CONFIDENCE
#: 4.7: an accounting role fills a blank dictionary role at this confidence...
ROLE_FILL_TAU = jev.DEFAULT_CHOICE_CONFIDENCE
#: ...and overrides a dictionary hit only at this one.
ROLE_OVERRIDE_TAU = 0.8
#: 4.8: a pass-1 conservation status replaces the presence test at this confidence.
PASS_STATUS_TAU = jev.DEFAULT_CHOICE_CONFIDENCE
#: 4.8: a variable is read in the callback window before its update at this P.
CALLBACK_READ_TAU = 0.5
#: 4.9: a spec item is enforced by a body at this P.
SPEC_ENFORCED_TAU = 0.5
#: 4.10: a documented invariant's status leaves `unknown` at this confidence.
INVARIANT_STATUS_TAU = jev.DEFAULT_CHOICE_CONFIDENCE
#: 4.11: a lifecycle state is terminal at this P.
TERMINAL_TAU = 0.5
#: 4.11: the hazard / invariant Choices are used at this confidence.
LIFECYCLE_CHOICE_TAU = jev.DEFAULT_CHOICE_CONFIDENCE

SEVERITY_LEVELS = ("informational", "low", "medium", "high", "critical")


def session_for(output_dir: Path | str | None) -> JevSession | None:
    """A p4 session rooted at the audit-output root, or ``None`` when unavailable.

    *output_dir* is the phase directory (``<root>/p4_manual_review``), so the
    decisions land in ``<root>/jev-decisions.json`` beside every other phase's.
    ``None`` means "do not build any state": the no-key path must not even read
    the extra source a state would need.
    """
    root = Path(output_dir).parent if output_dir is not None else None
    js = jev.session(root, phase=PHASE)
    return js if js.enabled else None


def consumer(artifact: str, path: str) -> str:
    return f"{P4_DIR}/{artifact}#{path}"


def _noul(ans: JevAnswer) -> dict:
    return {"probability": round(float(ans.value), 4), **ans.provenance()}


def fits(state: Any) -> bool:
    """Whether *state* is under the request cap (an over-cap state is refused)."""
    try:
        return len(json.dumps(state, sort_keys=True, separators=(",", ":"), default=str)) \
            <= STATE_CAP_CHARS
    except (TypeError, ValueError):
        return False


# ── source helpers (shell side) ─────────────────────────────────────────────

_EXCLUDED_SEGMENTS = frozenset({
    "test", "tests", "mock", "mocks", "script", "scripts", "node_modules", "lib",
    "out", "cache", "artifacts", "audit-output", "build", "target",
})


def production_sources(repo: Path | None) -> list[Path]:
    """Production ``.sol`` / ``.rs`` files, tests / mocks / vendored deps excluded."""
    if repo is None or not Path(repo).is_dir():
        return []
    repo = Path(repo)
    out = []
    for pattern in ("*.sol", "*.rs"):
        for f in sorted(repo.rglob(pattern)):
            try:
                parts = f.relative_to(repo).parts
            except ValueError:
                parts = f.parts
            low = f.name.lower()
            if any(p.lower() in _EXCLUDED_SEGMENTS for p in parts[:-1]):
                continue
            if ".t.sol" in low or "mock" in low or low.startswith("test"):
                continue
            out.append(f)
    return out


def locate_function(repo: Path | None, ref: str, files: list[Path] | None = None) -> str | None:
    """The repo-relative file that defines function *ref* (``fn`` or ``Contract.fn``).

    A ``Contract.fn`` reference prefers a file whose stem is the contract. The
    first file with a *bodied* declaration wins, so an interface is skipped.
    """
    from audit_core.jev_state import function_body

    if repo is None or not ref:
        return None
    name = str(ref).split("(")[0].strip()
    contract = ""
    if "." in name:
        contract, name = name.rsplit(".", 1)
    if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
        return None
    files = production_sources(repo) if files is None else files
    ordered = sorted(files, key=lambda f: (f.stem != contract.split(".")[-1], str(f)))
    for f in ordered:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not re.search(rf"\b(?:function|fn)\s+{re.escape(name)}\b", text):
            continue
        if function_body(text, name) is not None:
            try:
                return str(f.relative_to(repo))
            except ValueError:
                return str(f)
    return None


def function_source(repo: Path | None, ref: str, files: list[Path] | None = None) -> dict | None:
    """``{"file", "name", "function"}`` for *ref*, or ``None`` when not found."""
    from audit_core.jev_state import function_body

    rel = locate_function(repo, ref, files)
    if rel is None or repo is None:
        return None
    try:
        text = (Path(repo) / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    fn = function_body(text, str(ref).split("(")[0].split(".")[-1])
    if fn is None:
        return None
    from audit_core.redact import redact

    return {"file": rel, "name": fn["name"], "function": str(redact(fn["source"]))}


# ── 4.1 lane selection per target ───────────────────────────────────────────

_FP_KEYS = ("protocol", "category", "framework", "upgradeModel", "primaryContract",
            "ercsDetected", "compositionModel", "chains")


def lane_selection_request(fingerprint: dict | None, threat: dict | None) -> tuple[dict, dict]:
    """State: the fingerprint's identity facts, its contracts, the threat model's
    clusters and actors. One Noul per review lane. (4.1)"""
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    th = threat if isinstance(threat, dict) else {}
    scope = fp.get("scope") if isinstance(fp.get("scope"), dict) else {}
    state = {
        "fingerprint": {k: fp[k] for k in _FP_KEYS if fp.get(k)},
        "contracts": scope.get("contracts") or fp.get("contracts") or [],
        "riskClusters": [
            (c.get("name") if isinstance(c, dict) else str(c))
            for c in (th.get("riskClusters") or [])
        ],
        "actors": [
            (a.get("name") if isinstance(a, dict) else str(a))
            for a in (th.get("actors") or fp.get("actors") or [])
        ],
    }
    qs: dict[str, Question] = {
        lane: Noul(f"Does this target have a surface the {lane} review lane reviews ({desc})? "
                   f"Judge from the contracts and facts, not from field names.")
        for lane, desc in REVIEW_LANES.items()
    }
    return state, qs


def model_lane_signal(lane: str) -> str:
    return f"model:{lane}"


def apply_lane_answers(heuristic: set[str], answers: dict[str, JevAnswer]) -> tuple[set[str], dict]:
    """The signal set fed to the lane rules, and the ``jev`` block. Pure. (4.1)

    A lane is ADDED by the model only at :data:`LANE_TAU`; a lane the heuristic
    selected is never removed (the rules only ever see more signals).
    """
    signals = set(heuristic)
    lanes: dict[str, dict] = {}
    for lane, ans in sorted(answers.items()):
        added = ans.holds(LANE_TAU)
        if added:
            signals.add(model_lane_signal(lane))
        lanes[lane] = {**_noul(ans), "added": added}
    return signals, {"heuristicValue": sorted(heuristic), "lanes": lanes}


# ── 4.2 guard kind ──────────────────────────────────────────────────────────


def apply_access_answers(entry: Any, answers: dict[str, JevAnswer]) -> None:
    """Fold the shared 1.8 access answers into an ``AuthEntry``. Pure. (4.2)

    ``modifiers`` is what the identifier tail found and stays as measured; the
    model's guard kind sits beside it, and the tail verdict is the
    ``heuristicValue``.
    """
    heuristic = "guarded" if entry.modifiers else "unguarded"
    out: dict[str, Any] = {"heuristicValue": heuristic}
    gk = answers.get("guardKind")
    if gk is not None:
        label = gk.label(GUARD_KIND_TAU)
        entry.guardKind, _ = jev.fill_blank(entry.guardKind, gk, label)
        out["guardKind"] = {"value": label, **gk.provenance()}
    ur = answers.get("unprivilegedReach")
    if ur is not None:
        out["unprivilegedReach"] = _noul(ur)
    entry.jev = out


def model_unguarded(entry: dict) -> bool:
    """A guarded-by-the-tail entry the model reads as reachable by anyone. (4.2)

    Only a pause / no guard counts, and only when the shared "unprivileged
    reach" Noul clears its threshold, so a model answer never removes a writer
    the heuristic listed; it only surfaces one the tail test hid (#2456).
    """
    if not entry.get("modifiers") or entry.get("guardKind") not in ("none", "pause-only"):
        return False
    reach = ((entry.get("jev") or {}).get("unprivilegedReach") or {}).get("probability")
    return isinstance(reach, (int, float)) and reach >= UNPRIVILEGED_REACH_TAU


# ── 4.3 work-queue order ────────────────────────────────────────────────────

LEAD_PRIORITY = Score(
    "How likely is a manual review of this lead to find a real bug, weighted by how "
    "much value the code it points at controls?",
    ["very-low", "low", "medium", "high", "very-high"],
)

_LEAD_KEYS = ("entryPoint", "accessControl", "callChain", "finalPriority", "boostReasons",
              "detectors", "severity", "forkChanged", "tpProbability")


def lead_ref(lead: dict) -> tuple[str, int | str] | None:
    """``(file, line)`` or ``(Contract.fn, name)`` a lead points at, if any."""
    ep = str(lead.get("entryPoint") or "")
    m = re.match(r"^(.+\.\w+):(\d+)$", ep)
    if m:
        return m.group(1), int(m.group(2))
    return None


def order_leads(leads: list[dict], scores: dict[int, JevAnswer]) -> list[dict]:
    """Re-order the sequenced queue by the per-lead Score. Pure. (4.3)

    Ordering only (§2.3): ``finalPriority`` is p3's and stays. Each scored lead
    gets its position in the heuristic queue as ``heuristicValue`` and the
    Score beside it; an unscored lead sits at the neutral midpoint so a lead the
    model could not see is neither buried nor promoted. Ties keep the
    heuristic order.
    """
    if not scores:
        return leads
    keyed = []
    for idx, lead in enumerate(leads):
        ans = scores.get(idx)
        norm = 0.5
        if ans is not None:
            norm = ans.normalized()
            lead["heuristicValue"] = idx
            lead["jevPriority"] = LEAD_PRIORITY.levels[ans.level()]
            lead.update(ans.provenance())
        keyed.append((-norm, idx, lead))
    keyed.sort(key=lambda t: t[:2])
    return [t[2] for t in keyed]


def lead_group_request(entries: list[tuple[int, dict, dict | None]]) -> tuple[dict, dict]:
    """One request for every lead in one file. *entries* is ``(idx, lead, body)``."""
    rows, qs = [], {}
    for idx, lead, body in entries:
        row = {k: lead[k] for k in _LEAD_KEYS if lead.get(k) not in (None, "", [])}
        row["id"] = f"lead{idx}"
        if body:
            row["function"] = body.get("function", "")
        rows.append(row)
        qs[f"lead{idx}"] = LEAD_PRIORITY
    return {"leads": rows}, qs


# ── 4.4 attack objectives per contract ──────────────────────────────────────

OBJECTIVE_QUESTIONS: dict[str, str] = {
    "steal-funds": "moving assets it holds or controls to an attacker",
    "freeze-funds": "locking user or protocol funds so nobody can withdraw them",
    "manipulate-state": "driving its stored state to values its logic does not expect",
    "bypass-access-control": "calling a privileged function without holding the privilege",
    "break-invariants": "breaking an accounting or state invariant it relies on",
    "exploit-economic-flaws": "an economic attack (price, incentive, flash-loan or rounding abuse)",
    "exploit-timing-ordering": "transaction ordering, front-running or timing dependence",
    "exploit-upgradeability": "its proxy, initializer or upgrade path",
    "leak-information": "reading data it assumes is private or unpredictable",
    "exploit-error-handling": "an unchecked return value, a swallowed revert or bad error handling",
    "exploit-cross-system": "its dependence on another contract, oracle, bridge or chain",
    "exploit-deployment-init": "its deployment or initialisation (front-run init, bad constructor args)",
}


def objective_request(contract: str, skeleton: str, fund_bodies: list[str]) -> tuple[dict, dict]:
    """State: the contract's skeleton plus its fund-moving bodies. 12 Nouls. (4.4)"""
    state = {"contract": contract, "skeleton": skeleton, "fundMovingFunctions": fund_bodies}
    qs: dict[str, Question] = {
        label: Noul(f"Does this contract have a surface an attacker could target by {desc}?")
        for label, desc in OBJECTIVE_QUESTIONS.items()
    }
    return state, qs


def apply_objective_answer(heuristic: bool, ans: JevAnswer | None) -> tuple[bool, dict]:
    """Relevance of one objective for one contract, and its ``jev`` record. Pure. (4.4)"""
    if ans is None:
        return heuristic, {}
    rel = ans.holds(OBJECTIVE_TAU)
    return rel, {"relevant": {**_noul(ans), "heuristicValue": heuristic}}


# ── 4.5 risk cluster covered by a finding ───────────────────────────────────

_FINDING_KEYS = ("title", "detector", "reason", "category", "severity", "file", "line",
                 "matchesRiskCluster")


def cluster_request(cluster: dict | str, findings: list[tuple[dict, dict | None]]
                    ) -> tuple[dict, dict]:
    """All (cluster, finding) pairs of one cluster in one request. (4.5)"""
    cl = cluster if isinstance(cluster, dict) else {"name": str(cluster)}
    rows = []
    qs: dict[str, Question] = {}
    for i, (f, body) in enumerate(findings):
        row = {k: f.get(k) for k in _FINDING_KEYS if f.get(k) not in (None, "", [])}
        row["id"] = f"f{i}"
        if body:
            row["function"] = body.get("function", "")
        rows.append(row)
        qs[f"f{i}"] = Noul(f"Does finding f{i} address this risk cluster, i.e. is it a bug of "
                           f"the kind the cluster names in the code the cluster covers? Sharing "
                           f"a bug-class keyword is not enough.")
    state = {"cluster": {k: cl.get(k) for k in ("name", "description", "contracts", "category")
                         if cl.get(k)}, "findings": rows}
    return state, qs


def apply_cluster_answers(heuristic: bool, answers: dict[str, JevAnswer]) -> tuple[bool, dict]:
    """Whether the cluster is covered, and the per-pair record. Pure. (4.5)"""
    pairs = [{"finding": name, **_noul(a)} for name, a in sorted(answers.items(),
                                                                 key=lambda kv: int(kv[0][1:]))]
    covered = any(a.holds(CLUSTER_COVER_TAU) for a in answers.values())
    return covered, {"covered": covered, "heuristicValue": heuristic, "pairs": pairs}


# ── 4.6 MEV protection ──────────────────────────────────────────────────────

#: The shared 1.10 protection label → the protection 4B.3 reports as missing.
_PROTECTION_MISSING = {
    "slippage-and-deadline": "",
    "commit-reveal-or-private": "",
    "not-applicable": "",
    "slippage-only": "deadline",
    "deadline-only": "slippage",
    "none": "both",
}


def apply_mev_answers(heuristic_missing: str, answers: dict[str, JevAnswer]
                      ) -> tuple[str, dict]:
    """``(missingProtection or "" for no surface, jev)``. Pure. (4.6)

    The model emits a surface only when some vector clears
    :data:`MEV_VECTOR_TAU` and its protection Choice names something missing. A
    low-confidence protection answer keeps the heuristic's missing protection,
    so the model never invents a gap it is unsure of.
    """
    from audit_core.jev_questions import MEV_VECTORS

    vectors = {k: _noul(answers[k]) for k in MEV_VECTORS if k in answers}
    exposed = any(answers[k].holds(MEV_VECTOR_TAU) for k in MEV_VECTORS if k in answers)
    out: dict[str, Any] = {"heuristicValue": heuristic_missing, "vectors": vectors}
    prot = answers.get("protection")
    label = prot.label(MEV_PROTECTION_TAU) if prot is not None else "unknown"
    if prot is not None:
        out["protection"] = {"value": label, **prot.provenance()}
    if not exposed:
        return "", out
    if label == "unknown":
        return heuristic_missing, out
    return _PROTECTION_MISSING.get(label, heuristic_missing), out


# ── 4.7 accounting-variable role ────────────────────────────────────────────

ACCOUNTING_ROLES: dict[str, str] = {
    "totalAssets": "the total assets the contract holds or accounts for",
    "totalSupply": "the total supply of a share / receipt token",
    "balance": "a per-account balance or share ledger",
    "sharePrice": "a share-to-asset exchange rate or conversion",
    "debt": "outstanding debt or borrowed amount",
    "fee-reward": "an accrued fee, reward or index accumulator",
    "none": "not an accounting variable",
}


def role_question(name: str) -> Choice:
    return Choice(f"What accounting role does the state variable `{name}` play, judged from "
                  f"its declaration and the functions that read and write it?",
                  ACCOUNTING_ROLES)


def apply_role_answer(heuristic: str, ans: JevAnswer) -> tuple[str, dict]:
    """``(role, jev)`` for one variable. Pure. (4.7)

    Fills a blank dictionary role at :data:`ROLE_FILL_TAU` and overrides a
    dictionary hit only at :data:`ROLE_OVERRIDE_TAU`; ``none`` fills nothing.
    """
    tau = ROLE_OVERRIDE_TAU if heuristic else ROLE_FILL_TAU
    label = ans.label(tau)
    role = heuristic
    if label not in ("unknown", "none"):
        role = label
    return role, {"role": {"value": ans.label(ROLE_FILL_TAU), **ans.provenance(),
                           "heuristicValue": heuristic, "applied": role != heuristic}}


# ── 4.8 cross-contract accounting passes ────────────────────────────────────

CONSERVATION_STATUS = Choice(
    "Across this call chain, is every token amount that enters accounted for where it "
    "leaves (credited, debited, minted or burned consistently)?",
    {"verified": "value is conserved across the chain",
     "unverified": "the code shown cannot settle it",
     "suspicious": "value can be created, lost or double-counted across the chain"},
)
FLOW_RISK = Score("How risky is this chain's cross-contract accounting?", ["low", "medium", "high"])


def apply_flow_answers(flow: Any, answers: dict[str, JevAnswer]) -> None:
    """Fold the pass-1 answers into a ``CrossContractAccountingFlow``. Pure. (4.8)"""
    out: dict[str, Any] = {}
    st = answers.get("status")
    if st is not None:
        label = st.label(PASS_STATUS_TAU)
        rec = {"value": label, **st.provenance(), "heuristicValue": flow.conservationStatus}
        if label != "unknown":
            flow.conservationStatus = label
        out["conservationStatus"] = rec
    rk = answers.get("risk")
    if rk is not None:
        rec = {"value": FLOW_RISK.levels[rk.level()], **rk.provenance(), "heuristicValue": flow.risk}
        flow.risk = rec["value"]
        out["risk"] = rec
    if out:
        flow.jev = out


def callback_question(var: str) -> Noul:
    return Noul(f"Is `{var}` read inside a callback window (during an external call, token "
                f"hook or receive/fallback) before it is updated, so a re-entrant caller "
                f"sees a stale value?")


# ── 4.9 spec item enforced per layer ────────────────────────────────────────


def spec_item_question(layer: str, item: str) -> Noul:
    return Noul(f"Does this code enforce the {layer} spec item '{item}'? A check in a called "
                f"internal function or modifier counts; a comment, an event name or a "
                f"string does not.")


def apply_spec_answers(heuristic_missing: list[str], layer_answers: dict[str, list[tuple[str, JevAnswer]]],
                       layer_order: list[str]) -> tuple[list[str], dict]:
    """``(missing layers, jev)`` for one flow. Pure. (4.9)

    A layer the model was asked about is missing when any of its items falls
    below :data:`SPEC_ENFORCED_TAU`; a layer it was not asked about keeps the
    token-presence verdict.
    """
    layers: dict[str, Any] = {}
    missing: list[str] = []
    for layer in layer_order:
        pairs = layer_answers.get(layer)
        if not pairs:
            if layer in heuristic_missing:
                missing.append(layer)
            continue
        items = [{"item": it, "enforced": a.holds(SPEC_ENFORCED_TAU), **_noul(a)}
                 for it, a in pairs]
        layers[layer] = {"items": items, "heuristicValue": layer not in heuristic_missing}
        if not all(i["enforced"] for i in items):
            missing.append(layer)
    return missing, {"layers": layers, "heuristicValue": list(heuristic_missing)}


# ── 4.10 documented invariant status ────────────────────────────────────────

INVARIANT_STATUS = Choice(
    "Does the code shown enforce this documented invariant?",
    {"enforced": "every path that changes the state keeps the invariant",
     "violated": "a path in the code shown can break the invariant",
     "unknown": "the code shown cannot settle it"},
)
INVARIANT_SEVERITY = Score("If this invariant broke, how severe would the impact be?",
                           list(SEVERITY_LEVELS))


def apply_invariant_answers(item: Any, answers: dict[str, JevAnswer]) -> None:
    """Fold 4.10's answers into a ``SpecConformanceItem``. Pure.

    A low-confidence status stays ``unknown`` (§2.4); nothing here sets
    ``verified``.
    """
    out: dict[str, Any] = {}
    st = answers.get("status")
    if st is not None:
        label = st.label(INVARIANT_STATUS_TAU)
        out["status"] = {"value": label, **st.provenance(), "heuristicValue": item.status}
        item.status = label
    sv = answers.get("severity")
    if sv is not None:
        level = SEVERITY_LEVELS[sv.level()]
        out["severity"] = {"value": level, **sv.provenance(), "heuristicValue": item.severity}
        item.severity = level
    if out:
        item.jev = out


# ── 4.11 lifecycle state ────────────────────────────────────────────────────

LIFECYCLE_HAZARDS: dict[str, str] = {
    "no-exit": "a caller or asset can enter this state and never leave it",
    "unreachable-state": "the state can be left but never legitimately entered",
    "transition-guard": "a transition into or out of the state lacks a pre-state or caller check",
    "terminal-state": "an intended end state; no exit is by design",
    "no-transitions": "no entry or exit transition is visible in the code shown",
}


#: A Choice takes at most 255 options; "none" is one of them.
MAX_INVARIANT_OPTIONS = 250


def lifecycle_request(state_name: str, bodies: list[dict], invariants: list[str]
                      ) -> tuple[dict, dict]:
    """Four questions about one lifecycle state over its transition bodies. (4.11)"""
    state = {"state": state_name, "transitions": bodies, "invariants": invariants}
    qs: dict[str, Question] = {
        "terminal": Noul("Is this state terminal: an intended end state with no legitimate "
                         "exit, where nothing remains locked once it is reached?"),
        "hazard": Choice("Which hazard does this state's transition set carry?", LIFECYCLE_HAZARDS),
        "severity": Score("How severe is that hazard here?", list(SEVERITY_LEVELS)),
    }
    if invariants:
        opts = {f"i{i}": inv[:200] for i, inv in enumerate(invariants[:MAX_INVARIANT_OPTIONS])}
        opts["none"] = "none of the listed invariants"
        qs["invariant"] = Choice("Which invariant does this state's transition set protect?", opts)
    return state, qs


def apply_lifecycle_answers(*, explicit_terminal: bool, heuristic: dict, answers: dict[str, JevAnswer],
                            invariants: list[str]) -> tuple[dict, dict]:
    """``(values, jev)`` for one state; *heuristic* holds terminal/hazard/severity/invariant.

    An explicit upstream ``terminal`` flag is measured and stays authoritative:
    the model only fills the missing case. Pure. (4.11)
    """
    vals = dict(heuristic)
    out: dict[str, Any] = {}
    t = answers.get("terminal")
    if t is not None:
        out["terminal"] = {**_noul(t), "heuristicValue": heuristic["terminal"]}
        if not explicit_terminal:
            vals["terminal"] = t.holds(TERMINAL_TAU)
    h = answers.get("hazard")
    if h is not None:
        label = h.label(LIFECYCLE_CHOICE_TAU)
        out["hazard"] = {"value": label, **h.provenance(), "heuristicValue": heuristic["hazard"]}
        if label != "unknown":
            vals["hazard"] = label
    if explicit_terminal and vals["hazard"] == "no-exit":
        vals["hazard"] = heuristic["hazard"]
    s = answers.get("severity")
    if s is not None:
        level = SEVERITY_LEVELS[s.level()]
        out["severity"] = {"value": level, **s.provenance(), "heuristicValue": heuristic["severity"]}
        vals["severity"] = level
    inv = answers.get("invariant")
    if inv is not None:
        label = inv.label(LIFECYCLE_CHOICE_TAU)
        out["invariant"] = {"value": label, **inv.provenance(),
                            "heuristicValue": heuristic["invariant"]}
        if label.startswith("i") and label[1:].isdigit() and int(label[1:]) < len(invariants):
            vals["invariant"] = invariants[int(label[1:])]
    return vals, out


__all__ = [
    "ACCOUNTING_ROLES", "CONSERVATION_STATUS", "FLOW_RISK", "INVARIANT_SEVERITY",
    "INVARIANT_STATUS", "LEAD_PRIORITY", "LIFECYCLE_HAZARDS", "OBJECTIVE_QUESTIONS",
    "apply_access_answers", "apply_cluster_answers", "apply_flow_answers",
    "apply_invariant_answers", "apply_lane_answers", "apply_lifecycle_answers",
    "apply_mev_answers", "apply_objective_answer", "apply_role_answer", "apply_spec_answers",
    "callback_question", "cluster_request", "consumer", "fits", "function_source",
    "lane_selection_request", "lead_group_request", "lifecycle_request", "locate_function",
    "model_lane_signal", "model_unguarded", "objective_request", "order_leads",
    "production_sources", "role_question", "session_for", "spec_item_question",
]
