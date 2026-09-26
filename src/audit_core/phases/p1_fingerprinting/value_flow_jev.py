"""Typed-model (Jev) answers for the value-flow scan: rows 1.9 and 1.10. (#3713)

``run_value_flow_scan`` calls :func:`apply_jev` only when the model is
available, so a keyless ``value-flow.json`` is byte-identical to one produced
before this module existed.

* 1.9 (#3846) asks only about the token-compatibility checks the source pass
  left ``unknown`` because value moved through a helper it cannot follow, and
  only when that helper's body can be found: the helper body is the new
  evidence. A decided check is never re-asked. The four-state shape holds:
  ``safe`` above ``TOKEN_SAFE_TAU``, ``unsafe`` at or below
  ``TOKEN_UNSAFE_TAU``, ``unknown`` in between.
* 1.10 (#3852) answers, per value-moving function, the custody role and the
  rounding direction (a Choice each) and the MEV vectors (the shared p1/p4
  request), and the target's accounting model (a Choice fed by the custody
  answers). Each answer sits beside the helper-name value it would replace.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.jev import Choice, JevAnswer, JevSession, Noul
from audit_core.models import TokenCompatibilityCheck, TokenCompatibilityEntry, ValueFlow
from audit_core.phases.p1_fingerprinting import jev_p1

#: The seven weird-token behaviours, keyed by `TokenCompatibilityEntry` field.
TOKEN_BEHAVIOURS: dict[str, str] = {
    "feeOnTransfer": "fee-on-transfer tokens, where the amount received is less than "
                     "the amount sent",
    "rebasing": "rebasing tokens, whose balances change without a transfer",
    "erc777Callback": "ERC-777 or other hook tokens that call back into the receiver "
                      "during a transfer",
    "zeroDecimals": "tokens with unusual decimals (0, or more than 18)",
    "noReturnTransfer": "tokens whose transfer returns nothing, or returns false "
                        "instead of reverting",
    "pausable": "pausable tokens whose transfers revert while paused",
    "blocklist": "tokens with a blocklist that makes a transfer to some addresses revert",
}
_HELPER_BODIES = 3

CUSTODY_ROLES: dict[str, str] = {
    "direct": "the contract holds the tokens itself",
    "external": "value is deposited into, or withdrawn from, an external protocol",
    "accounting-only": "only internal balances move; the contract holds nothing",
    "bridge": "value is locked or released for another chain",
    "pass-through": "value moves through the contract without being held",
    "none": "the function moves no value",
}
ROUNDING = {
    "up": "rounds in favour of the protocol when it receives (ceil)",
    "down": "rounds down (floor / Solidity truncation)",
    "mixed": "rounds in both directions",
    "none": "does no division or scaling",
}
ACCOUNTING_MODELS = ["ERC-4626 vault", "share-based", "debt-tracking", "reward-index",
                     "balance-tracking", "none detected"]
_NOT_DETECTED = "NOT DETECTED: review needed"


def _helper_bodies(texts: dict[str, str], calls: list[str]) -> dict[str, str]:
    """Bodies of the helpers value leaves through, from any in-scope file."""
    from audit_core.jev_state import function_body

    out: dict[str, str] = {}
    for call in calls:
        name = call.split("(")[0].split(".")[-1].strip()
        if not name or name in out:
            continue
        for rel in sorted(texts):
            fn = function_body(texts[rel], name)
            if fn is not None:
                out[call] = fn["source"]
                break
        if len(out) >= _HELPER_BODIES:
            break
    return out


def token_questions(dims: list[str]) -> dict[str, Noul]:
    return {d: Noul(f"Is this function safe against {TOKEN_BEHAVIOURS[d]}, including "
                    f"inside the helper it moves value through?") for d in dims}


def apply_token_answer(check: TokenCompatibilityCheck, ans: JevAnswer) -> None:
    """Write a four-state verdict from one Noul into an ``unknown`` check. Pure-ish.

    Only ``unknown`` is ever rewritten, and an unsure answer leaves it
    ``unknown``: a low-confidence answer never becomes the more probable of
    ``safe`` / ``unsafe``. (#3846)
    """
    if check.status != "unknown":
        return
    p = float(ans.value)
    status = ("safe" if p >= jev_p1.TOKEN_SAFE_TAU
              else "unsafe" if p <= jev_p1.TOKEN_UNSAFE_TAU else "unknown")
    check.status = status
    check.safe = status == "safe"
    check.jev["status"] = jev_p1.stamp(ans, value=status, heuristicValue="unknown")


def _unknown_dims(entry: TokenCompatibilityEntry) -> list[str]:
    return [d for d in TOKEN_BEHAVIOURS if getattr(entry, d).status == "unknown"]


def _file_custody(vf: ValueFlow, rel: str) -> str:
    vc = vf.valueCustody
    if any(d == rel or d.startswith(f"{rel} (") for d in vc.direct):
        return "bridge" if any(d.startswith(f"{rel} (bridge") for d in vc.direct) else "direct"
    if any(e.startswith(f"{rel} →") for e in vc.external):
        return "external"
    if any(a.startswith(f"{rel}:") for a in vc.accountingOnly):
        return "accounting-only"
    return ""


CUSTODY_QUESTIONS = {
    "custodyRole": Choice("What custody role does this function play for the value it "
                          "moves?", CUSTODY_ROLES),
    "roundingDirection": Choice("Which way does this function round the amounts it "
                                "computes?", ROUNDING),
}


def apply_jev(js: JevSession, repo: Path, sources: list[tuple[str, str]],
              fingerprint: dict, vf: ValueFlow) -> ValueFlow:
    """Rows 1.9 and 1.10 over a finished heuristic ``ValueFlow``. Imperative shell."""
    from audit_core import jev_questions as jq
    from audit_core.jev_state import function_state

    texts = {rel.replace("\\", "/"): text for rel, text in sources}
    tokens = list(fingerprint.get("ercsDetected") or [])

    # ── 1.9: the unknown token-compatibility rows ───────────────────────────
    rows: list[tuple[TokenCompatibilityEntry, list[str], dict]] = []
    for entry in vf.tokenCompatibilityMatrix:
        dims = _unknown_dims(entry)
        if not dims:
            continue
        helpers = _helper_bodies(texts, list(entry.indirectCalls))
        if not helpers:
            continue  # nothing the pass could not already see: no new evidence
        st = function_state(repo, entry.file, entry.function,
                            context={"helpers": helpers, "tokens": tokens})
        if "skippedReason" not in st:
            rows.append((entry, dims, st))
    results = js.ask_many(
        [(st, token_questions(dims)) for _e, dims, st in rows],
        consumers=[jev_p1.consumer("value-flow.json",
                                   f"tokenCompatibilityMatrix[{e.file}#{e.function}]")
                   for e, _d, _s in rows])
    for (entry, dims, _st), res in zip(rows, results, strict=True):
        for d in dims:
            ans = res.get(d)
            if ans is not None:
                apply_token_answer(getattr(entry, d), ans)

    # ── 1.10: per value-moving function ─────────────────────────────────────
    fns = list(dict.fromkeys((e.file.replace("\\", "/"), e.function)
                             for e in vf.tokenCompatibilityMatrix))
    states = [function_state(repo, rel, fn, context={"tokens": tokens}) for rel, fn in fns]
    mev_reqs = [jq.mev_request(repo, rel, fn) for rel, fn in fns]
    live = [i for i, st in enumerate(states) if "skippedReason" not in st]
    cres = js.ask_many(
        [(states[i], CUSTODY_QUESTIONS) for i in live],
        consumers=[jev_p1.consumer("value-flow.json", f"jev.functions[{fns[i][0]}#{fns[i][1]}]")
                   for i in live])
    mlive = [i for i in live if "skippedReason" not in mev_reqs[i][0]]
    mres = dict(zip(mlive, js.ask_many(
        [mev_reqs[i] for i in mlive],
        consumers=[jev_p1.consumer("value-flow.json",
                                   f"mevExposure[{fns[i][0]}#{fns[i][1]}]") for i in mlive]),
        strict=True))
    per_fn: dict[str, dict] = {}
    custody_facts: dict[str, str] = {}
    protections: list[str] = []
    mev = vf.mevExposure
    lists = {"sandwich": mev.sandwichTargets, "frontrun": mev.frontrunTargets,
             "backrun": mev.backrunTargets}
    for i, res in zip(live, cres, strict=True):
        rel, fn = fns[i]
        key = f"{rel}#{fn}"
        row: dict = {}
        c = res.get("custodyRole")
        if c is not None:
            label = c.label(jev_p1.VALUE_FLOW_TAU)
            row["custodyRole"] = jev_p1.stamp(c, value=label,
                                              heuristicValue=_file_custody(vf, rel))
            custody_facts[key] = label
        r = res.get("roundingDirection")
        if r is not None:
            row["roundingDirection"] = jev_p1.stamp(
                r, value=r.label(jev_p1.VALUE_FLOW_TAU),
                heuristicValue=vf.roundingStrategy.direction)
        m = mres.get(i)
        if m is not None and m.ok:
            vectors: dict = {}
            for vec in jq.MEV_VECTORS:
                a = m.get(vec)
                if a is None:
                    continue
                flagged = float(a.value) >= jev_p1.MEV_TAU
                target = f"{fn} ({rel})"
                heur = target in lists.get(vec, [])
                vectors[vec] = jev_p1.stamp(a, value=flagged or heur, heuristicValue=heur)
                # A sure answer adds the function; an unsure one never flags it,
                # and a heuristic flag is never removed by the model alone.
                if flagged and vec in lists and target not in lists[vec]:
                    lists[vec].append(target)
            prot = m.get("protection")
            if prot is not None:
                plabel = prot.label(jev_p1.VALUE_FLOW_TAU)
                row["mevProtection"] = jev_p1.stamp(prot, value=plabel)
                if plabel not in ("unknown", "not-applicable"):
                    protections.append(f"{fn} ({rel}): {plabel}")
            row["mev"] = vectors
        if row:
            per_fn[key] = row
    if per_fn:
        vf.jev["functions"] = per_fn
    if mev.slippageProtection == _NOT_DETECTED and protections:
        vf.jev["mevExposure.slippageProtection"] = {"heuristicValue": _NOT_DETECTED}
        mev.slippageProtection = "per function (Jev): " + "; ".join(protections[:10])
        vf.jev["mevExposure.slippageProtection"]["value"] = mev.slippageProtection

    # ── 1.10: the target's accounting model, fed the custody answers ────────
    if custody_facts:
        res = js.ask(
            jev_p1.target_state(repo, sorted(texts), {"custodyRoles": custody_facts}),
            {"accountingModel": Choice("Which accounting model does this protocol use?",
                                       ACCOUNTING_MODELS)},
            consumer=jev_p1.consumer("value-flow.json", "accountingModel"))
        a = res.get("accountingModel")
        if a is not None:
            label = a.label(jev_p1.VALUE_FLOW_TAU)
            heuristic = vf.accountingModel
            parts = [p.strip() for p in heuristic.split("+")]
            if label != "unknown" and label not in parts:
                vf.accountingModel = label
            vf.jev["accountingModel"] = jev_p1.stamp(
                a, value=vf.accountingModel if label != "unknown" else "unknown",
                heuristicValue=heuristic)
    return vf
