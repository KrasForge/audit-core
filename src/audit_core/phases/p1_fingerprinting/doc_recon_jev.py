"""Typed-model (Jev) spec drift per (documented claim, function): row 1.12. (#3863)

``recon.specDrift[]`` had a model and no producer: the docs were dumped to
``raw/collected-docs.txt`` for the agent and nothing ever compared a claim to
the code. This row does not extract claims, which is the generative half: it
reads the policy sentences the p2 ``expected_policies`` pass already wrote
(row 2.21), resolves each to the function that implements it, and asks one
Choice per pair: honoured, violated or not applicable. A low-confidence answer
is recorded as ``unknown``, never as ``honoured``.

An entry is a lead for the spec-conformance lane, not a finding: nothing here
sets a status or a severity. ``run_doc_recon`` calls this only when the model
is available, so a keyless run leaves ``specDrift`` empty, as before.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.jev import Choice, JevSession
from audit_core.models import Recon, SpecDriftItem
from audit_core.phases.p1_fingerprinting import jev_p1

VERDICT = Choice(
    "Does this function do what the documented claim says it does?",
    {
        "honoured": "the function implements the claim as written",
        "violated": "the function contradicts the claim (wrong basis, party, amount, "
                    "check or destination)",
        "n/a": "the claim is not about this function",
    },
)
#: Policies asked per run; each is one request.
_MAX_CLAIMS = 200


def load_policies(audit_root: Path | None) -> list[dict]:
    """The p2 ``expected-policies.json`` policies, or ``[]`` when absent."""
    if audit_root is None:
        return []
    path = audit_root / "p2_threat_modeling" / "expected-policies.json"
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return []
    pols = data.get("policies") if isinstance(data, dict) else None
    return [p for p in (pols or []) if isinstance(p, dict) and p.get("statement")]


def _find_function_file(repo: Path, files: list[Path], name: str) -> str:
    pat = re.compile(rf"\bfunction\s+{re.escape(name)}\s*\(")
    for f in files:
        try:
            if pat.search((repo / f).read_text(errors="replace")):
                return str(f).replace("\\", "/")
        except OSError:
            continue
    return ""


def _state(repo: Path, files: list[Path], policy: dict) -> dict:
    from audit_core.jev_state import function_state, locus_state

    ctx = {"claim": str(policy.get("statement") or "")}
    locus = str(policy.get("locus") or "").strip()
    if locus and (":" in locus or "#" in locus):
        st = locus_state(repo, locus, context=ctx)
        if "skippedReason" not in st:
            return st
    fn = str(policy.get("function") or "").strip()
    if fn:
        rel = _find_function_file(repo, files, fn)
        if rel:
            return function_state(repo, rel, fn, context=ctx)
    return {"skippedReason": "no implementing function could be resolved"}


def apply_jev(js: JevSession, repo: Path, scope: dict, recon: Recon,
              policies: list[dict]) -> Recon:
    """Fill ``recon.specDrift[]`` from the claim/function answers. Imperative shell."""
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths

    files = iter_source_paths(repo, scope)
    items = [(p, _state(repo, files, p)) for p in policies[:_MAX_CLAIMS]]
    live = [(p, st) for p, st in items if "skippedReason" not in st]
    results = js.ask_many(
        [(st, {"verdict": VERDICT}) for _p, st in live],
        consumers=[jev_p1.consumer("recon.json", f"specDrift[{p.get('id') or i}]")
                   for i, (p, _st) in enumerate(live)])
    for (p, st), res in zip(live, results, strict=True):
        ans = res.get("verdict")
        if ans is None:
            continue
        label = ans.label(jev_p1.SPEC_DRIFT_TAU)
        source = str(p.get("source") or "doc")
        recon.specDrift.append(SpecDriftItem(
            docSource=f"{source} ({p['id']})" if p.get("id") else source,
            claim=str(p.get("statement") or ""),
            actual=label,
            location=f"{st.get('file')}:{st.get('line')}",
            jev={"actual": jev_p1.stamp(ans, value=label, heuristicValue="",
                                        function=st.get("name", ""))},
        ))
    return recon
