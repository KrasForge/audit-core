"""Phase 4 typed-decision consumers, rows 4.1 to 4.11. (#3716)

Phase 4's automated halves (4A review prep, 4B semi-automated review, the
business-logic and lifecycle lanes) decide which lanes run, which functions are
guarded, which leads come first, which attack objectives apply, which clusters
are covered, what MEV protection is missing, what role an accounting variable
plays, how the cross-contract passes read, whether a spec item is enforced,
what a documented invariant's status is and what a lifecycle state's hazard
is. Every one of them was decided by a keyword table, a token overlap or a
name stem (``openwiki/integrations/jev.md`` §3.4). This module asks the same
questions of the code itself.

The rules every function here follows, so a reviewer can check one shape:

* **Off is unchanged.** Each entry point returns at once when
  :func:`audit_core.jev.enabled` is false, without reading a file, so a run
  without ``TYPESAFE_API_KEY`` writes the bytes it wrote before.
* **A probability is a ranking signal.** An answer may reorder, flag, fill a
  blank, or override a keyword label above :data:`OVERRIDE_MIN_CONFIDENCE`
  with the keyword value kept as ``heuristicValue``. It never sets a finding
  status, ``verified`` or ``matchesRiskCluster``, and a heuristic flag is never
  dropped silently: what an answer keeps out of a list is recorded with its
  decision id.
* **Every answer is on the record.** Each consumer string names the artifact
  field it feeds, and the row carries ``answer.record(...)`` under ``jev``.

The functions are the imperative shell around :func:`audit_core.jev.ask_many`;
the producers call them at the points named in each docstring.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from audit_core import jev, jev_questions, jev_state
from audit_core.jev import Answer, Choice, JevResult, Noul, Question, Score
from audit_core.phases.p4_manual_review.lifecycle_review import _ONE_WAY_MARKERS

PHASE = "p4"

RP = "p4_manual_review/review-prep.json"
WS = "p4_manual_review/review-workspace.json"
BL = "p4_manual_review/business-logic-review.json"
LC = "p4_manual_review/lifecycle-review.json"

#: The confidence a Choice must clear before it replaces a keyword label (the
#: keyword label is kept as ``heuristicValue``). The design calls for a
#: bench-set threshold (``bugbench --jev-field``, #3879); until bugbench has
#: measured these fields it is the client's conservative default, so a label
#: under it lands as "no override", never as the more probable option.
OVERRIDE_MIN_CONFIDENCE = jev.CHOICE_MIN_CONFIDENCE


def _label(a: Answer | None) -> str:
    return jev.choice_label(a, min_confidence=OVERRIDE_MIN_CONFIDENCE)


def _upstream(output_dir: Path | str | None, phase_dir: str, name: str) -> dict:
    """A sibling phase's artifact from the run root, or ``{}``. Never raises."""
    root = jev.audit_root(output_dir)
    if root is None:
        return {}
    try:
        data = json.loads((root / phase_dir / name).read_text(errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _read(repo: Path | str, rel: str) -> str:
    try:
        return (Path(repo) / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _level_label(a: Answer | None, levels: Sequence[str]) -> str:
    """The Score's most likely level name when its confidence clears the bar."""
    if a is None or a.confidence < OVERRIDE_MIN_CONFIDENCE:
        return ""
    lvl = a.level
    return levels[lvl] if 0 <= lvl < len(levels) else ""


# ── 4.1 review lanes per target (#3856) ─────────────────────────────────────

#: What each p4 review lane reviews, as a property of the whole target. The
#: per-function wording of the same lanes is ``jev_questions.LANE_QUESTIONS``
#: (row 2.16); this one is asked once per target, over the fingerprint.
TARGET_LANE_SURFACES: dict[str, str] = {
    "access-control": "privileged roles, owners or admin functions whose guards must be checked",
    "accounting": "balances, shares, debt, fees or rewards whose bookkeeping must reconcile",
    "oracle-pricing": "prices, exchange rates or oracle reads that value assets",
    "reentrancy-composition": "external calls, callbacks or hooks made while state is mid-update",
    "upgradeability": "proxies, upgradeable implementations, initializers or delegatecall",
    "cross-chain": "cross-chain messages, bridges or bridged assets",
    "mev-ordering": "outcomes that depend on transaction ordering: swaps, auctions, liquidations",
    "business-logic": "protocol-specific rules whose correctness depends on the protocol's intent",
    "spec-conformance": "documented policies, formulas or specifications the code must match",
    "account-abstraction": "ERC-4337 accounts or paymasters, modular-account hooks or "
                           "smart-account signature validation",
}

#: The ``signal(...)`` a confident yes adds; ``review_lanes.dl`` routes each to
#: its lane, so the why-provenance names the model as the reason.
MODEL_SIGNAL_PREFIX = "model:"


def target_lane_question(lane: str) -> Noul:
    return Noul(
        f"Does this target have a surface the {lane} review lane examines, that "
        f"is, {TARGET_LANE_SURFACES[lane]}? Judge from the contracts, standards, "
        f"actors and value flows listed, not from the names of empty fields.")


_FP_KEYS = ("protocol", "category", "framework", "chains", "upgradeModel",
            "upgradeSurface", "primaryContract", "ercsDetected", "protocolCategories")


def _nonempty(v: Any) -> bool:
    return v not in (None, "", [], {}, 0, False)


def _lane_state(fingerprint: Mapping, threat: Mapping, output_dir: Path | str | None) -> dict:
    """The fingerprint facts a lane answer is judged on. Values only, no empty fields."""
    fp = fingerprint if isinstance(fingerprint, Mapping) else {}
    state: dict[str, Any] = {k: fp[k] for k in _FP_KEYS if _nonempty(fp.get(k))}
    scope = fp.get("scope") if isinstance(fp.get("scope"), Mapping) else {}
    contracts = (scope or {}).get("contracts") or (scope or {}).get("sourceContracts")
    if _nonempty(contracts):
        state["contracts"] = contracts
    deps = [d.get("name") for d in fp.get("dependencies") or []
            if isinstance(d, Mapping) and d.get("name")]
    if deps:
        state["dependencies"] = deps
    actors = _upstream(output_dir, "p1_fingerprinting", "actors.json")
    rows = [{"name": a.get("name"), "powers": a.get("powers")}
            for a in actors.get("actors") or [] if isinstance(a, Mapping) and a.get("name")]
    if rows:
        state["actors"] = rows
    vf = _upstream(output_dir, "p1_fingerprinting", "value-flow.json")
    summary = {k: vf[k] for k in ("valueCustody", "feeExtractionPoints", "accountingModel",
                                  "mevExposure", "roundingStrategy") if _nonempty(vf.get(k))}
    if summary:
        state["valueFlow"] = summary
    th = threat if isinstance(threat, Mapping) else {}
    clusters = [c.get("name") if isinstance(c, Mapping) else c
                for c in th.get("riskClusters") or []]
    if any(clusters):
        state["riskClusters"] = [c for c in clusters if c]
    return state


def lane_signals(fingerprint: Mapping | None, threat: Mapping | None,
                 heuristic_lanes: set[str], *,
                 output_dir: Path | str | None) -> tuple[set[str], dict]:
    """``(model signals, jev records)`` for the ten review lanes. (4.1)

    One request per target, ten Nouls. A confident yes adds the lane's
    ``model:<lane>`` signal; nothing removes a signal, so a lane the substring
    distiller selected is always still selected. A target whose fingerprint
    carries no value at all is not asked about: the #2363 failure was lanes
    selected from field names, and an empty state would invite the same.
    """
    if not jev.enabled():
        return set(), {}
    state = _lane_state(fingerprint or {}, threat or {}, output_dir)
    if not state:
        return set(), {}
    qs = {lane: target_lane_question(lane) for lane in TARGET_LANE_SURFACES}
    res = jev.ask(state, qs, output_dir=output_dir, phase=PHASE,
                  consumer=f"{RP}#laneRouting.jev.lanes")
    signals: set[str] = set()
    recs: dict[str, dict] = {}
    for lane in TARGET_LANE_SURFACES:
        a = res.get(lane)
        if a is None:
            continue
        st = jev.noul_state(a)
        recs[lane] = a.record(state=st, heuristicValue=lane in heuristic_lanes)
        if st == "yes":
            signals.add(MODEL_SIGNAL_PREFIX + lane)
    return signals, recs


# ── 4.2 guarded, and by what (#3861) ────────────────────────────────────────

GUARD_KINDS: dict[str, str] = {
    "none": "nothing stops an arbitrary caller from reaching the state write",
    "owner/role": "an owner, admin or role check (a modifier, an inline msg.sender "
                  "check, a guard helper or a role library)",
    "pause-only": "only a pause or circuit-breaker check: any caller passes while unpaused",
    "initializer": "an initializer guard that lets it run once",
    "per-record": "a check that the caller owns the record it touches (msg.sender is "
                  "the depositor, the position owner, the signer)",
}

GUARD_KIND = Choice.of(
    "Which kind of guard stops an arbitrary caller from reaching this function's "
    "state write? A pause check is not access control.", GUARD_KINDS)

#: The guard kinds that leave the state write open to an arbitrary caller.
OPEN_GUARD_KINDS = frozenset({"none", "pause-only"})


def _heuristic_guard_kind(modifiers: Sequence[str]) -> str:
    """Today's reading of the signature tail: any listed token counts as access control."""
    return "owner/role" if modifiers else "none"


def _p1_reach(actors: Mapping, fn: str, rel: str) -> dict | None:
    """Row 1.8's recorded reach answer for *fn* (``actors.json`` → ``jev``)."""
    j = actors.get("jev") if isinstance(actors.get("jev"), Mapping) else {}
    for listing, key in (("missingAuthFunctions", fn), ("unprotectedSetters", f"{fn} ({rel})")):
        rec = ((j or {}).get(listing) or {}).get(key)
        if isinstance(rec, Mapping) and rec.get("decisionId"):
            return dict(rec)
    return None


def classify_guards(repo: Path, entries: list, *, output_dir: Path | str | None) -> None:
    """Fill ``AuthEntry.jev`` with the guard kind and the shared reach answer. (4.2)

    The guard kind is a Choice over the function body, its modifiers' bodies
    and the guard helpers it calls. Reachability shares row 1.8: p1's recorded
    answer is carried by its decision id when p1 asked about the function, and
    otherwise the same Noul is asked here about the same state. The entry's
    ``modifiers`` stay as extracted (``heuristicValue``); the 4B coverage-gap
    aggregation reads a confident ``none`` / ``pause-only`` as an unguarded
    writer, a flag it adds and never removes.
    """
    if not jev.enabled() or not entries:
        return
    from audit_core.phases.p1_fingerprinting.jev_p1 import _guard_context

    actors = _upstream(output_dir, "p1_fingerprinting", "actors.json")
    texts: dict[str, str] = {}
    reqs, kept = [], []
    for i, e in enumerate(entries):
        if not str(e.file).endswith(".sol") or not e.function:
            continue
        if e.file not in texts:
            texts[e.file] = _read(repo, e.file)
        state = jev_state.function_state(
            repo, e.file, e.function,
            context={"modifiers": list(e.modifiers),
                     "guards": _guard_context(texts[e.file], e.function)})
        if "skippedReason" in state:
            continue
        p1 = _p1_reach(actors, e.function, e.file)
        qs: dict[str, Question] = {"guardKind": GUARD_KIND}
        if p1 is None:
            qs["reachable"] = jev_questions.UNPRIVILEGED_REACH
        reqs.append((state, qs, f"{RP}#authSurface[{i}]"))
        kept.append((e, p1))
    for (e, p1), res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                            strict=True):
        if not res:
            continue
        a = res.get("guardKind")
        if a is not None:
            e.jev["guardKind"] = a.record(label=_label(a),
                                          heuristicValue=_heuristic_guard_kind(e.modifiers))
        r = res.get("reachable")
        if r is not None:
            e.jev["reachable"] = r.record(state=jev.noul_state(r),
                                          heuristicValue=not e.modifiers)
        elif p1 is not None:
            e.jev["reachable"] = {**p1, "source": "p1_fingerprinting/actors.json"}


def open_guard(entry: Mapping) -> bool:
    """A guarded ``authSurface`` row whose model guard kind leaves the write open."""
    rec = ((entry.get("jev") or {}) if isinstance(entry, Mapping) else {}).get("guardKind")
    return isinstance(rec, Mapping) and rec.get("label") in OPEN_GUARD_KINDS


# ── 4.3 work-queue order (#3864) ────────────────────────────────────────────

LEAD_LEVELS: tuple[str, ...] = (
    "very unlikely: the lead points at code with no reachable bug or no value",
    "unlikely: a pattern match on code that is probably sound",
    "plausible: worth a careful read, the code handles value or privilege",
    "likely: the code at the lead looks wrong and controls value",
    "very likely: a reachable bug that controls significant value",
)

LEAD_SCORE = Score(
    "How likely is a manual review of this lead to find a real bug, weighted by "
    "how much value the code it points at controls?", LEAD_LEVELS)

_LOCUS_RE = re.compile(r"^(?P<file>.+\.\w+):(?P<line>\d+)$")


def _lead_locus(repo: Path, lead: Mapping) -> tuple[str, int] | None:
    ep = str(lead.get("entryPoint") or "")
    m = _LOCUS_RE.match(ep)
    if m:
        return m.group("file"), int(m.group("line"))
    return jev_questions.locate(repo, ep)


def order_leads(repo: Path, leads: list[dict], *, output_dir: Path | str | None) -> list[dict]:
    """Reorder the review work queue by one Score per lead. (4.3)

    All the leads in one file go in one request, each with its ``file:line``
    window, the enclosing function and the detector's rationale. Ordering only:
    the scored leads are re-sorted among the queue positions they already hold,
    an unscored lead keeps its place, and each scored lead carries its incoming
    position as ``heuristicValue``. ``finalPriority`` is p3's and is untouched.
    """
    if not jev.enabled() or not leads:
        return leads
    by_file: dict[str, list[tuple[int, int]]] = {}
    for idx, lead in enumerate(leads):
        loc = _lead_locus(repo, lead)
        if loc is not None:
            by_file.setdefault(loc[0], []).append((idx, loc[1]))
    reqs: list[jev.Request] = []
    plans: list[Any] = []
    for rel, members in by_file.items():
        views: dict[str, Any] = {}
        qs: dict[str, Question] = {}
        for idx, line in members:
            w = jev_state.window_state(repo, rel, line, radius=10)
            if "skippedReason" in w:
                continue
            lead = leads[idx]
            key = f"lead_{idx}"
            views[key] = {
                "entryPoint": lead.get("entryPoint"),
                "rationale": {k: lead[k] for k in ("accessControl", "boostReasons",
                                                   "detectors", "severity", "callChain")
                              if _nonempty(lead.get(k))},
                "snippet": w.get("snippet", ""),
                "function": w.get("function", ""),
            }
            qs[key] = LEAD_SCORE
        if qs:
            reqs.append(({"file": rel, "leads": views}, qs,
                         {k: f"{RP}#synthesisLeads[{k.split('_', 1)[1]}].reviewScore" for k in qs}))
            plans.append(list(qs))
    scores: dict[int, float] = {}
    for keys, res in zip(plans, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                         strict=True):
        for key in keys:
            a = res.get(key) if res else None
            if a is None:
                continue
            idx = int(key.split("_", 1)[1])
            scores[idx] = float(a.value)
            leads[idx]["jev"] = {**(leads[idx].get("jev") or {}),
                                 "reviewScore": a.record(heuristicValue=idx)}
    if not scores:
        return leads
    slots = sorted(scores)
    ranked = sorted(slots, key=lambda i: (-scores[i], i))
    out = list(leads)
    for slot, src in zip(slots, ranked, strict=True):
        out[slot] = leads[src]
    return out


# ── 4.4 attack objectives per contract (#3873) ──────────────────────────────

#: What each of the twelve 4B.6 objectives attacks, keyed by its label.
OBJECTIVE_SURFACES: dict[str, str] = {
    "steal-funds": "funds an attacker could move to an address they choose",
    "freeze-funds": "funds or functions an attacker could lock so users cannot use them",
    "manipulate-state": "state an attacker could push into a value the protocol did not intend",
    "bypass-access-control": "privileged functions whose guard an attacker could get past",
    "break-invariants": "accounting or protocol invariants an attacker could break",
    "exploit-economic-flaws": "prices, rates, incentives or flash-loanable positions",
    "exploit-timing-ordering": "outcomes that depend on timing, ordering or front-running",
    "exploit-upgradeability": "upgrade, proxy, initializer or delegatecall paths",
    "leak-information": "secrets, commitments or private data exposed on chain",
    "exploit-error-handling": "unchecked return values, silent failures or revert handling",
    "exploit-cross-system": "calls into or trust in another protocol, oracle or chain",
    "exploit-deployment-init": "deployment, constructor or initialisation steps",
}


def objective_question(label: str) -> Noul:
    return Noul(
        f"Does this contract have a surface the attack objective '{label}' targets, "
        f"that is, {OBJECTIVE_SURFACES[label]}? Judge from its declarations and "
        f"the fund-moving function bodies, not from its name.")


_FUND_MOVE_RE = re.compile(
    r"\.(?:transfer|transferFrom|safeTransfer|safeTransferFrom|send)\s*\("
    r"|\.call\s*\{\s*value|\b_?(?:mint|burn)\s*\(")
_FN_DECL_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


def fund_moving_bodies(source: str, *, limit: int = 8) -> dict[str, str]:
    """The bodies in *source* that move value, up to *limit*."""
    from audit_core.source_bodies import function_body

    out: dict[str, str] = {}
    for m in _FN_DECL_RE.finditer(source):
        if len(out) >= limit or m.group(1) in out:
            continue
        body = function_body(source, m.group(1)) or ""
        if _FUND_MOVE_RE.search(body):
            out[m.group(1)] = body
    return out


def _contract_key(name: str) -> str:
    base = str(name).replace("\\", "/").rsplit("/", 1)[-1]
    return re.sub(r"\.(sol|vy|rs)$", "", base).split(".", 1)[0]


def answer_objectives(repo: Path | None, contracts: Sequence[str], labels: Sequence[str], *,
                      output_dir: Path | str | None) -> dict[str, JevResult]:
    """Twelve Nouls per contract, one request each. ``{contract: result}``. (4.4)"""
    if not jev.enabled() or repo is None or not contracts:
        return {}
    reqs, names = [], []
    for name in dict.fromkeys(contracts):
        key = _contract_key(name)
        skeleton = jev_questions.contract_skeleton(repo, key)
        if not skeleton:
            continue
        source = jev_questions.contract_source(repo, key)
        state = {"contract": key, "skeleton": skeleton,
                 "fundMovingFunctions": fund_moving_bodies(source)}
        qs = {f"obj_{n}": objective_question(lab) for n, lab in enumerate(labels, 1)}
        reqs.append((state, qs, f"{WS}#attackChecklist[{key}].relevant"))
        names.append(name)
    return {n: r for n, r in zip(names, jev.ask_many(reqs, output_dir=output_dir,
                                                     phase=PHASE), strict=True) if r}


def objective_relevant(res: JevResult | None, n: int, heuristic: set[int]) -> tuple[bool, dict | None]:
    """``(relevant, record)`` for objective *n*, or the heuristic and ``None``.

    The keyword set is never shrunk: an objective it selected stays relevant.
    When the keyword map fired nothing it used to flip to all-True; with an
    answer, an objective the model confidently rules out is dropped from that
    fallback, and an unsure one stays in it (unknown is not "irrelevant").
    """
    base = n in heuristic if heuristic else True
    a = res.get(f"obj_{n}") if res else None
    if a is None:
        return base, None
    st = jev.noul_state(a)
    relevant = (n in heuristic or st == "yes") if heuristic else st != "no"
    return relevant, a.record(state=st, heuristicValue=base)


# ── 4.5 risk cluster covered by a finding (#3877) ───────────────────────────


def cluster_cover_question(cluster: str, title: str) -> Noul:
    return Noul(
        f"Does the finding '{title}' address the risk cluster '{cluster}': is the "
        f"weakness it reports the one the cluster describes, in the code it points at?")


def judge_cluster_coverage(repo: Path | None, clusters: list[tuple[str, dict, list[dict]]], *,
                           output_dir: Path | str | None) -> dict[str, tuple[bool | None, dict]]:
    """Per heuristically covered cluster, ``(covered, record)``. (4.5)

    *clusters* is ``(name, cluster record, covering findings)``. All the pairs
    of one cluster go in one request. ``covered`` is ``False`` only when every
    pair is a confident no (the keyword match was the only link), ``True``
    when one pair is a confident yes, and ``None`` otherwise, which keeps the
    keyword verdict.
    """
    if not jev.enabled() or not clusters:
        return {}
    reqs: list[jev.Request] = []
    plans: list[Any] = []
    for name, cluster, findings in clusters:
        views: dict[str, Any] = {}
        qs: dict[str, Question] = {}
        for k, f in enumerate(findings):
            title = str(f.get("title") or f.get("detector") or f.get("reason") or "")[:200]
            view: dict[str, Any] = {"title": title, "category": f.get("category", ""),
                                    "reason": str(f.get("reason") or "")[:600],
                                    "file": f.get("file", ""), "line": f.get("line", 0)}
            try:
                line = int(f.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
            if repo is not None and f.get("file") and line > 0:
                w = jev_state.window_state(repo, str(f["file"]), line, radius=10)
                if "skippedReason" not in w:
                    view["snippet"] = w.get("snippet", "")
                    view["function"] = w.get("function", "")
            views[f"f_{k}"] = view
            qs[f"f_{k}"] = cluster_cover_question(name, title)
        if not qs:
            continue
        cl = {k: v for k, v in cluster.items() if k != "jev"} if cluster else {"name": name}
        reqs.append(({"cluster": cl, "findings": views}, qs,
                     f"{WS}#coverageGaps.jev.clusterCoverage[{name}]"))
        plans.append((name, [str(v["title"]) for v in views.values()], list(qs)))
    out: dict[str, tuple[bool | None, dict]] = {}
    for (name, titles, keys), res in zip(plans, jev.ask_many(reqs, output_dir=output_dir,
                                                             phase=PHASE), strict=True):
        if not res:
            continue
        pairs: dict[str, dict] = {}
        states: list[str] = []
        for title, key in zip(titles, keys, strict=True):
            a = res.get(key)
            st = jev.noul_state(a)
            states.append(st)
            if a is not None:
                pairs[title or key] = a.record(state=st)
        covered: bool | None = None
        if "yes" in states:
            covered = True
        elif states and all(s == "no" for s in states):
            covered = False
        out[name] = (covered, {"heuristicValue": True, "covered": covered, "pairs": pairs})
    return out


# ── 4.6 MEV surface and the missing protection (#3880) ──────────────────────

MISSING_PROTECTIONS: dict[str, str] = {
    "both": "neither a minimum-output (slippage) bound nor a deadline",
    "slippage": "a deadline is checked but no minimum-output (slippage) bound",
    "deadline": "a slippage bound is checked but no deadline",
    "none": "both a slippage bound and a deadline are checked, here or in a "
            "function this body calls",
}

MISSING_PROTECTION = Choice.of(
    "This function moves value in a way an observer could front-run or sandwich. "
    "Which protection does it lack? Count a check wherever it sits: in this body, "
    "a modifier, or an internal function it calls.", MISSING_PROTECTIONS)


def _p1_mev(value_flow: Mapping | None) -> dict[str, dict]:
    """Row 1.10's per-function MEV vector records, keyed ``file:function``."""
    fns = (((value_flow or {}).get("jev") or {}).get("functions") or {})
    out: dict[str, dict] = {}
    for key, row in fns.items() if isinstance(fns, Mapping) else ():
        mev = row.get("mev") if isinstance(row, Mapping) else None
        if isinstance(mev, Mapping) and mev:
            out[str(key)] = dict(mev)
    return out


def _protection_state(repo: Path, rel: str, where: int | str, text: str) -> dict:
    state = jev_state.function_state(repo, rel, where)
    if "skippedReason" in state:
        return state
    called = jev_questions.called_bodies(text, state.get("function", ""))
    return {**state, "calledFunctions": called} if called else state


def judge_mev_surfaces(repo: Path, surfaces: list, value_flow: Mapping | None, *,
                       output_dir: Path | str | None) -> list:
    """Typed protection answers on each MEV surface, plus p1-flagged surfaces. (4.6)

    Each surface found by the verb / selector / window heuristic is asked the
    protection Choice over its body and the bodies it calls; a confident label
    replaces ``missingProtection`` and the window verdict stays as
    ``heuristicValue``. Row 1.10's recorded MEV-vector answers ride along.
    A value-moving function the heuristic missed is added only when p1's
    vector answer cleared ``NOUL_YES`` and the protection answer names a
    missing protection with confidence.
    """
    if not jev.enabled():
        return surfaces
    from audit_core.models import MevSurface

    p1 = _p1_mev(value_flow)
    texts: dict[str, str] = {}

    def text_of(rel: str) -> str:
        if rel not in texts:
            texts[rel] = _read(repo, rel)
        return texts[rel]

    reqs: list[jev.Request] = []
    plans: list[Any] = []
    for i, s in enumerate(surfaces):
        state = _protection_state(repo, s.file, s.line, text_of(s.file))
        if "skippedReason" in state:
            continue
        reqs.append((state, {"missingProtection": MISSING_PROTECTION},
                     f"{WS}#mevSurfaces[{i}]"))
        plans.append(("existing", s, None))
    have = {(s.file, s.function) for s in surfaces}
    for key, vectors in sorted(p1.items()):
        rel, _, fn = key.rpartition(":")
        if not rel or (rel, fn) in have:
            continue
        if not any(float(r.get("probability") or 0) >= jev.NOUL_YES
                   for r in vectors.values() if isinstance(r, Mapping)):
            continue
        state = _protection_state(repo, rel, fn, text_of(rel))
        if "skippedReason" in state:
            continue
        reqs.append((state, {"missingProtection": MISSING_PROTECTION},
                     f"{WS}#mevSurfaces[{rel}:{fn}]"))
        plans.append(("p1", None, (rel, fn, int(state.get("line") or 0), vectors)))
    out = list(surfaces)
    for (kind, s, extra), res in zip(plans, jev.ask_many(reqs, output_dir=output_dir,
                                                         phase=PHASE), strict=True):
        a = res.get("missingProtection") if res else None
        if a is None:
            continue
        label = _label(a)
        if kind == "existing":
            s.jev["missingProtection"] = a.record(label=label,
                                                  heuristicValue=s.missingProtection)
            known = p1.get(f"{s.file}:{s.function}")
            if known:
                s.jev["mevVectors"] = known
            if label != "unknown":
                s.missingProtection = label
            continue
        rel, fn, line, vectors = extra
        if label in ("unknown", "none"):
            continue
        out.append(MevSurface(
            function=fn, file=rel, line=line, missingProtection=label,
            isValueChanging=True,
            jev={"missingProtection": a.record(label=label, heuristicValue="not detected"),
                 "mevVectors": vectors, "emittedBy": "p1 MEV-vector answer (row 1.10)"}))
    return out


# ── 4.7 accounting-variable role (#3882) ────────────────────────────────────

#: The roles 4B.1 names, with ``none`` for a variable that is not one.
ACCOUNTING_ROLES: dict[str, str] = {
    "totalAssets": "the total assets the contract holds or manages",
    "totalSupply": "the total supply of shares or tokens issued",
    "balance": "a per-account balance or share ledger",
    "sharePrice": "an exchange rate or share price",
    "debt": "debt, borrowings or a liability",
    "fee-reward": "an accrued fee, reward or index",
    "none": "not an accounting quantity (a config value, a counter, a flag)",
}

ACCOUNTING_ROLE = Choice.of(
    "Given this state variable's declaration and the functions that read and "
    "write it, which accounting role does it play?", ACCOUNTING_ROLES)

_STATE_DECL_RE = re.compile(
    r"^\s*(?P<type>u?int\d*|mapping\s*\([^;]*?\))\s+"
    r"(?:(?:public|private|internal|constant|immutable)\s+)*(?P<name>[A-Za-z_]\w*)\s*[;=]",
    re.M)


def _state_vars(code: str) -> list[tuple[str, str, str]]:
    """``(name, type, declaration line)`` for numeric/mapping state variables."""
    out = []
    for m in _STATE_DECL_RE.finditer(code):
        end = code.find("\n", m.start())
        decl = code[m.start():end if end != -1 else len(code)]
        # A visibility keyword marks a contract state variable; a local
        # declaration inside a body carries none.
        if not re.search(r"\b(public|private|internal|constant|immutable)\b", decl):
            continue
        if re.search(r"\b(constant|immutable)\b", decl):
            continue
        out.append((m.group("name"), re.sub(r"\s+", " ", m.group("type")), decl.strip()))
    return out


def _users(text: str, var: str, *, limit: int = 6) -> dict[str, str]:
    from audit_core.source_bodies import function_body

    out: dict[str, str] = {}
    pat = re.compile(rf"\b{re.escape(var)}\b")
    for m in _FN_DECL_RE.finditer(text):
        if len(out) >= limit:
            break
        body = function_body(text, m.group(1)) or ""
        if pat.search(body) and m.group(1) not in out:
            out[m.group(1)] = body
    return out


def classify_accounting_roles(repo: Path, per_file: dict, *,
                              output_dir: Path | str | None) -> None:
    """Add a role to the state variables the name dictionary does not list. (4.7)

    ``per_file`` is 4B.1's ``{rel: AccountingEquation}`` (created on demand).
    One request per file, one Choice per unlisted numeric or mapping state
    variable, over its declaration and the bodies that use it. A confident
    role other than ``none`` adds the variable with that role, which is what
    gives it a property stub; ``heuristicValue`` is the dictionary's ``""``.
    A dictionary hit is never re-labelled: no bench-set threshold yet exists
    to override one with.
    """
    if not jev.enabled():
        return
    from audit_core.kernel import strip_noncode
    from audit_core.models import AccountingEquation, AccountingVar
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        _classify_accounting_role,
        _sol_files,
    )

    reqs: list[jev.Request] = []
    plans: list[Any] = []
    for sol in _sol_files(repo):
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            continue
        text = _read(repo, rel)
        if not text:
            continue
        eq = per_file.get(rel)
        known = {v.name for v in eq.variables} if eq else set()
        cands = [(n, t, d) for n, t, d in _state_vars(strip_noncode(text))
                 if n not in known and not _classify_accounting_role(n)]
        if not cands:
            continue
        variables = {n: {"type": t, "declaration": d, "usedIn": _users(text, n)}
                     for n, t, d in cands}
        qs = {f"role_{n}": ACCOUNTING_ROLE for n, _t, _d in cands}
        reqs.append(({"file": rel, "contract": sol.stem, "variables": variables}, qs,
                     {k: f"{WS}#accountingEquations[{rel}].variables[{k[5:]}].role" for k in qs}))
        plans.append((rel, sol.stem, cands))
    for (rel, stem, cands), res in zip(plans, jev.ask_many(reqs, output_dir=output_dir,
                                                           phase=PHASE), strict=True):
        if not res:
            continue
        for name, vtype, _decl in cands:
            a = res.get(f"role_{name}")
            label = _label(a)
            if a is None or label in ("unknown", "none"):
                continue
            eq = per_file.setdefault(rel, AccountingEquation(contract=stem))
            eq.variables.append(AccountingVar(
                contract=stem, name=name, varType=vtype, role=label,
                jev={"role": a.record(label=label, heuristicValue="")}))


# ── 4.8 the cross-contract accounting passes (#3889) ────────────────────────

CONSERVATION_STATUSES: dict[str, str] = {
    "verified": "value entering the chain is accounted for at every contract it crosses",
    "unverified": "the code shown does not settle whether value is conserved",
    "suspicious": "value can be created, lost or left untracked along the chain",
}

CONSERVATION_STATUS = Choice.of(
    "Across this cross-contract call chain, is the value moved conserved? A "
    "contract that only routes calls and never holds value need not transfer.",
    CONSERVATION_STATUSES)

FLOW_RISK_LEVELS: tuple[str, ...] = (
    "low: no value at risk on this chain",
    "medium: value moves but the accounting looks consistent",
    "high: value can be mis-accounted along the chain",
)

FLOW_RISK = Score("How much value is at risk of being mis-accounted along this chain?",
                  FLOW_RISK_LEVELS)


def stale_read_question(var: str) -> Noul:
    return Noul(
        f"Inside the callback window (after control passes to an external callback "
        f"and before the state is updated), is the variable '{var}' read while it "
        f"still holds a stale value? Answer no when every read happens after its update.")


def judge_flows(repo: Path, flows: list, roles: Mapping[str, Mapping[str, str]], *,
                output_dir: Path | str | None) -> list:
    """Pass 1 status Choice and risk Score per flow; flows reordered by the Score. (4.8)

    A confident status replaces ``conservationStatus`` (the presence-test value
    stays as ``heuristicValue``). The risk Score is ordering only: ``risk``
    keeps its value and the flows are sorted by the expected level.
    """
    if not jev.enabled() or not flows:
        return flows
    reqs, kept = [], []
    for i, f in enumerate(flows):
        fns = sorted({f"{e.contract}.{e.function}" for e in f.tokenTransfers if e.function})
        state = {
            "chain": list(f.chain), "contracts": list(f.contracts),
            "transfers": [{"contract": e.contract, "function": e.function,
                           "type": e.transferType, "file": e.file, "line": e.line}
                          for e in f.tokenTransfers[:40]],
            "functions": jev_questions.bodies(repo, fns),
            "skeletons": {c: jev_questions.contract_skeleton(repo, c) for c in f.contracts},
            "accountingRoles": {c: dict(roles.get(c, {})) for c in f.contracts},
        }
        reqs.append((state, {"status": CONSERVATION_STATUS, "risk": FLOW_RISK},
                     {"status": f"{WS}#crossContractAccounting.flows[{i}].conservationStatus",
                      "risk": f"{WS}#crossContractAccounting.flows[{i}].risk"}))
        kept.append(f)
    order: dict[int, float] = {}
    for f, res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if not res:
            continue
        a = res.get("status")
        if a is not None:
            label = _label(a)
            f.jev["conservationStatus"] = a.record(label=label,
                                                   heuristicValue=f.conservationStatus)
            if label != "unknown":
                f.conservationStatus = label
        r = res.get("risk")
        if r is not None:
            f.jev["risk"] = r.record(heuristicValue=f.risk)
            order[id(f)] = float(r.value)
    if not order:
        return flows
    # Ordering only, and stable: an unscored flow keeps its position.
    slots = [i for i, f in enumerate(flows) if id(f) in order]
    ranked = sorted(slots, key=lambda i: (-order[id(flows[i])], i))
    out = list(flows)
    for slot, src in zip(slots, ranked, strict=True):
        out[slot] = flows[src]
    return out


def judge_callback_hazards(repo: Path, hazards: list, roles: Mapping[str, Mapping[str, str]],
                           *, output_dir: Path | str | None) -> tuple[list, list[dict]]:
    """Pass 5: a Noul per (variable, callback) pair. ``(kept, suppressed)``. (4.8)

    The pass fired on ``var in text`` anywhere in a file with a callback. One
    request per contract carries its callback bodies and, per variable, the
    bodies that read it. A hazard whose variable is confidently read only after
    its update leaves ``callbackHazards`` and is recorded, with its decision id,
    in the returned ``suppressed`` list; an unsure one stays.
    """
    if not jev.enabled() or not hazards:
        return hazards, []
    from audit_core.phases.p4_manual_review.semi_automated_review import _CALLBACK_RE
    from audit_core.source_bodies import function_body

    by_contract: dict[str, list] = {}
    for h in hazards:
        by_contract.setdefault(h.contract, []).append(h)
    reqs: list[jev.Request] = []
    plans: list[Any] = []
    for contract, hs in by_contract.items():
        source = jev_questions.contract_source(repo, contract)
        if not source:
            continue
        callbacks: dict[str, str] = {}
        for m in _CALLBACK_RE.finditer(source):
            name = m.group(0).split("(", 1)[0].strip()
            body = function_body(source, name)
            if body and name not in callbacks:
                callbacks[name] = body
        variables = {
            h.staleVariable: {"role": roles.get(contract, {}).get(h.staleVariable, ""),
                              "readIn": _users(source, h.staleVariable)}
            for h in hs}
        qs = {f"stale_{k}": stale_read_question(h.staleVariable) for k, h in enumerate(hs)}
        reqs.append(({"contract": contract, "callbacks": callbacks, "variables": variables,
                      "skeleton": jev_questions.contract_skeleton(repo, contract)}, qs,
                     {f"stale_{k}": f"{WS}#crossContractAccounting.callbackHazards"
                                    f"[{contract}.{h.staleVariable}]" for k, h in enumerate(hs)}))
        plans.append(hs)
    drop: dict[int, dict] = {}
    for hs, res in zip(plans, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if not res:
            continue
        for k, h in enumerate(hs):
            a = res.get(f"stale_{k}")
            if a is None:
                continue
            st = jev.noul_state(a)
            rec = a.record(state=st, heuristicValue=True)
            if st == "no":
                drop[id(h)] = {"contract": h.contract, "staleVariable": h.staleVariable,
                               "chain": list(h.chain), "staleRead": rec}
            else:
                h.jev["staleRead"] = rec
    return [h for h in hazards if id(h) not in drop], list(drop.values())


# ── 4.9 spec item enforced per layer (#3896) ────────────────────────────────


def enforces_question(layer: str, item: str) -> Noul:
    return Noul(
        f"Does this function enforce the {layer} item '{item}'? Count a check "
        f"wherever it runs: in the body, a modifier, or an internal function the "
        f"body calls. A comment or a string that mentions the rule does not "
        f"enforce it.")


def judge_flow_layers(repo: Path | None, flow: str,
                      layers: Sequence[tuple[str, list[str], Mapping[str, bool | None]]], *,
                      output_dir: Path | str | None) -> dict[str, dict[str, tuple[bool | None, dict]]]:
    """``{layer: {item: (found, record)}}`` for one flow, in one request. (4.9)

    ``layers`` is ``(label, items, {item: heuristic found})``; ``found`` is
    the model's yes/no, or ``None`` when unsure (the caller then keeps the
    token-presence verdict).
    """
    if not jev.enabled() or repo is None or not layers:
        return {}
    state = jev_questions.code_state(repo, flow)
    if "skippedReason" in state:
        return {}
    called = jev_questions.called_bodies(_read(repo, state["file"]), state.get("function", ""))
    if called:
        state = {**state, "calledFunctions": called}
    qs: dict[str, Question] = {}
    keys: dict[str, tuple[str, str]] = {}
    for label, items, _found in layers:
        for k, item in enumerate(items):
            key = f"{label.replace('-', '_')}_{k}"
            qs[key] = enforces_question(label, item)
            keys[key] = (label, item)
    if not qs:
        return {}
    res = jev.ask(state, qs, output_dir=output_dir, phase=PHASE,
                  consumer={k: f"{BL}#items[{flow}].jev.layers.{lab}" for k, (lab, _i) in keys.items()})
    if not res:
        return {}
    heur = {label: found for label, _items, found in layers}
    out: dict[str, dict[str, tuple[bool | None, dict]]] = {}
    for key, (label, item) in keys.items():
        a = res.get(key)
        if a is None:
            continue
        st = jev.noul_state(a)
        found = True if st == "yes" else False if st == "no" else None
        out.setdefault(label, {})[item] = (
            found, a.record(state=st, heuristicValue=heur[label].get(item)))
    return out


# ── 4.10 documented-invariant status (#3899) ────────────────────────────────

INVARIANT_STATUSES: dict[str, str] = {
    "enforced": "the functions shown keep the invariant on every path",
    "violated": "a path through the functions shown breaks the invariant",
    "unknown": "the code shown does not settle it",
}

INVARIANT_STATUS = Choice.of(
    "Do the functions that touch this invariant's state keep it?", INVARIANT_STATUSES)

SEVERITY_LEVELS: tuple[str, ...] = ("informational", "low", "medium", "high", "critical")

INVARIANT_SEVERITY = Score(
    "If this invariant were broken, how severe would the consequence be?",
    tuple(f"{s}" for s in SEVERITY_LEVELS))

#: The Choice label's spelling in ``SpecConformanceItem.status``.
_STATUS_FIELD = {"enforced": "enforced", "violated": "unenforced"}


def judge_invariants(repo: Path | None, items: list, *, output_dir: Path | str | None) -> None:
    """Status Choice and severity Score per documented invariant. (4.10)

    The state is the invariant text and the bodies of the functions it names
    (``related``, carried in ``enforcedAt``). An invariant with no function
    that locates is not asked about and stays ``unknown``. A confident
    ``enforced`` / ``violated`` replaces the constant ``unknown`` (``violated``
    is written as the field's ``unenforced``); a confident Score level replaces
    the constant ``medium``. Both constants stay as ``heuristicValue``.
    """
    if not jev.enabled() or repo is None or not items:
        return
    reqs, kept = [], []
    for i, it in enumerate(items):
        fns = jev_questions.bodies(repo, list(it.enforcedAt))
        if not fns:
            continue
        reqs.append(({"invariant": it.spec, "category": it.category, "functions": fns},
                     {"status": INVARIANT_STATUS, "severity": INVARIANT_SEVERITY},
                     {"status": f"{BL}#items[invariant:{i}].status",
                      "severity": f"{BL}#items[invariant:{i}].severity"}))
        kept.append(it)
    for it, res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if not res:
            continue
        a = res.get("status")
        if a is not None:
            label = _label(a)
            it.jev["status"] = a.record(label=label, heuristicValue=it.status)
            if label in _STATUS_FIELD:
                it.status = _STATUS_FIELD[label]
        s = res.get("severity")
        if s is not None:
            sev = _level_label(s, SEVERITY_LEVELS)
            it.jev["severity"] = s.record(label=sev or "unknown", heuristicValue=it.severity)
            if sev:
                it.severity = sev


# ── 4.11 lifecycle hazard, terminal state, invariant pick (#3901) ───────────

LIFECYCLE_HAZARDS: dict[str, str] = {
    "no-exit": "callers or assets can enter this state and never leave it",
    "unreachable-state": "the state has exits but nothing legitimately enters it",
    "transition-guard": "transitions in and out exist; the risk is a missing pre-state "
                        "or caller check",
    "terminal-state": "an intended end state; no exit is needed",
    "no-transitions": "no transition in or out is visible in the code",
}

LIFECYCLE_HAZARD = Choice.of(
    "Given the functions that enter and leave this lifecycle state, which hazard "
    "does the state present?", LIFECYCLE_HAZARDS)

NO_INVARIANT = "none of these"


def _p2_terminal(state_machines: Mapping | None, state: str) -> dict | None:
    """Row 2.28's recorded terminal answer for *state*, from state-machine-analysis.json."""
    for sm in (state_machines or {}).get("machines") or []:
        rec = (((sm or {}).get("jev") or {}).get("terminal") or {}).get(state) \
            if isinstance(sm, Mapping) else None
        if isinstance(rec, Mapping) and rec.get("decisionId"):
            return {**rec, "source": "p2_threat_modeling/state-machine-analysis.json"}
    return None


def _machine_of(state_machines: Mapping | None, state: str) -> str:
    for sm in (state_machines or {}).get("machines") or []:
        if isinstance(sm, Mapping) and state in (sm.get("enumMembers") or []):
            return str(sm.get("enumName") or sm.get("stateVariable") or "")
    return ""


def judge_lifecycle(repo: Path | None, states: list[dict], candidates: list[str],
                    state_machines: Mapping | None, *,
                    output_dir: Path | str | None) -> dict[int, dict[str, Any]]:
    """Four answers per lifecycle state: ``{index: {name: Answer | record}}``. (4.11)

    *states* are ``{state, entry, exit, explicit}`` rows. The terminal Noul is
    the shared row 2.28 question: when p2 recorded an answer for the same
    state it is carried (``terminalRecord``) and not asked again, and an
    explicit upstream ``terminal`` flag is never asked about at all. A state
    with no entry or exit function has no transition body to judge and is
    skipped.
    """
    if not jev.enabled() or repo is None or not states:
        return {}
    inv_labels = {f"inv_{k}": text for k, text in enumerate(candidates)}
    reqs: list[jev.Request] = []
    plans: list[Any] = []
    for idx, s in enumerate(states):
        fns = list(dict.fromkeys([*s["entry"], *s["exit"]]))
        if not fns:
            continue
        transitions = jev_questions.bodies(repo, fns)
        if not transitions:
            continue
        qs: dict[str, Question] = {"hazard": LIFECYCLE_HAZARD, "severity": INVARIANT_SEVERITY}
        # A one-way transition pseudo-state has no exit by construction
        # (#2368); the markers are lifecycle_review's own.
        settled = s["explicit"] or any(m in s["state"] for m in _ONE_WAY_MARKERS)
        p2 = None if settled else _p2_terminal(state_machines, s["state"])
        if not settled and p2 is None:
            qs["terminal"] = jev_questions.terminal_state_question(
                _machine_of(state_machines, s["state"]) or "this protocol's lifecycle",
                s["state"])
        if candidates:
            qs["invariant"] = Choice.of(
                "Which of these invariants does this state's transition set protect?",
                {**inv_labels, NO_INVARIANT: None})
        state = {"state": s["state"], "entryFunctions": s["entry"],
                 "exitFunctions": s["exit"], "transitions": transitions,
                 "invariants": inv_labels}
        reqs.append((state, qs, f"{LC}#items[{s['state']}]"))
        plans.append((idx, p2))
    out: dict[int, dict[str, Any]] = {}
    for (idx, p2), res in zip(plans, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                              strict=True):
        row: dict[str, Any] = {k: res.get(k) for k in ("hazard", "severity", "terminal",
                                                         "invariant")} if res else {}
        if p2 is not None:
            row["terminalRecord"] = p2
        row["inv_labels"] = inv_labels
        if any(v is not None for k, v in row.items() if k != "inv_labels"):
            out[idx] = row
    return out
