"""Phase 4.15 — business-logic / spec-conformance review lane.

The bugs static tools never find are the ones where the code faithfully does
something *other than what the spec says*. This lane maps every documented
invariant (`invariants.json`) and every spec-vs-code drift signal
(`recon.json` `specDrift[]`) to the concrete review action that confirms the
code upholds it — surfacing, in particular, spec claims with no corresponding
enforcement.

Doc 4.15 (§15.1) makes the reconstructed ``flowSpecs[]`` "the oracle": for each
flow the code is diffed across four layers — preconditions (guards), state
transitions, postconditions and events. This lane implements the pragmatic core
of that diff, emitting a per-flow ``enforced``/``unenforced`` conformance item
(a spec-required guard/write/event the code lacks marks the flow unenforced).
Full §15.3 state-machine graph conformance (missing/extra edges) is a follow-up.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.exploit_chaining import SEVERITY_RANK, severity_rank
from audit_core.models import BusinessLogicReview, SpecConformanceItem

PHASE = "business-logic-review"

# Severity ordering is owned by ``audit_core.exploit_chaining`` (the canonical
# ladder shared across phases). The valid-severity set is derived from it so a
# critical/informational finding can never silently miss the ladder, and "info"
# stays a tolerated alias of the canonical "informational".
_VALID_SEV = set(SEVERITY_RANK)


def _norm_sev(sev: str, default: str = "medium") -> str:
    s = (sev or "").strip().lower()
    if s not in _VALID_SEV:
        return default
    # Standardise the info-spelling at this write boundary: "info" is a tolerated
    # input alias but findings are emitted as the canonical "informational".
    return "informational" if s == "info" else s


def _invariant_items(invariants: dict) -> list[SpecConformanceItem]:
    items: list[SpecConformanceItem] = []
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in invariants.get(category) or []:
            if not isinstance(inv, dict):
                continue
            desc = str(inv.get("description", "")).strip()
            if not desc:
                continue
            related = [r for r in (inv.get("related") or []) if isinstance(r, str)]
            items.append(SpecConformanceItem(
                spec=desc,
                category=category,
                status="unknown",
                enforcedAt=related,
                reviewerPrompt=(
                    f"Confirm the {category} invariant \"{desc}\" is enforced"
                    + (f" at {', '.join(related)}" if related else
                       " somewhere in the code")
                ),
                severity="medium",
            ))
    return items


def _drift_items(spec_drift: list) -> list[SpecConformanceItem]:
    items: list[SpecConformanceItem] = []
    for d in spec_drift or []:
        if not isinstance(d, dict):
            continue
        claim = str(d.get("claim", "")).strip()
        if not claim:
            continue
        actual = str(d.get("actual", "")).strip()
        location = str(d.get("location", "")).strip()
        items.append(SpecConformanceItem(
            spec=claim,
            category="spec-drift",
            status="drift",
            enforcedAt=[location] if location else [],
            reviewerPrompt=(
                f"Docs claim \"{claim}\" but the code "
                f"{actual or 'appears to differ'}"
                + (f" ({location})" if location else "")
                + " — resolve the spec-vs-code gap"
            ),
            severity=_norm_sev(d.get("severity", ""), "high"),
        ))
    return items


def _threat_drift_items(spec_drift_findings: list) -> list[SpecConformanceItem]:
    """Adapt threat-model ``specDriftFindings[]`` to conformance items.

    ``SpecDriftFinding`` uses ``layer``/``expected``/``actual``/``severity``
    (vs. recon ``specDrift``'s ``claim``/``actual``/``location``). Doc 4.15 names
    ``threat-model.specDriftFindings[]`` as an input but the lane only read
    ``recon.specDrift``, silently ignoring it. (#1085)
    """
    items: list[SpecConformanceItem] = []
    for d in spec_drift_findings or []:
        if not isinstance(d, dict):
            continue
        expected = str(d.get("expected", "")).strip()
        if not expected:
            continue
        actual = str(d.get("actual", "")).strip()
        layer = str(d.get("layer", "")).strip()
        items.append(SpecConformanceItem(
            spec=expected,
            category="spec-drift",
            status="drift",
            enforcedAt=[layer] if layer else [],
            reviewerPrompt=(
                f"Docs claim \"{expected}\" but the code "
                f"{actual or 'appears to differ'}"
                + (f" ({layer} layer)" if layer else "")
                + " — resolve the spec-vs-code gap"
            ),
            severity=_norm_sev(d.get("severity", ""), "high"),
        ))
    return items


# ── flowSpecs[] conformance (Doc 4.15 §15.1) ─────────────────────────────
#
# The reconstructed ``flowSpecs[]`` are the oracle; the code is the thing under
# test. These are pragmatic presence checks in the repo's scanner style (a
# guard/write/event the spec names must show up in the code), not a semantic
# proof — an ``enforced`` item still routes the reviewer to confirm the guard is
# *correct*, only ``unenforced`` flows point at a concrete missing layer.

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")

# Prose words that carry no code signal — dropped so matching keys on the
# identifier/keyword tokens a flowSpec shares with the source.
_STOPWORDS = frozenset({
    "the", "must", "be", "is", "are", "and", "or", "of", "to", "an", "for",
    "before", "after", "that", "with", "not", "no", "only", "can", "should",
    "when", "then", "this", "into", "from", "has", "have", "was", "were", "its",
    "which", "any", "all", "each", "every", "such", "than", "but", "via",
    "state", "value", "amount", "caller", "user", "account",
})

# A line that looks like a guard / precondition check in Solidity or Rust
# (require/assert/revert/modifier/if, plus Soroban ``require_auth`` and the
# ``require!``/``ensure!`` macros).
_GUARD_RE = re.compile(
    r"\b(require|assert|revert|if|elif|else\s+if|modifier|ensure|panic)\b"
    r"|require!|assert!|ensure!|msg\.sender|require_auth|only[A-Z_]\w*",
    re.IGNORECASE,
)

# A line that emits an event (Solidity ``emit``, Soroban ``events().publish``,
# an event-declaration / ``#[..event..]`` attribute line).
_EMIT_RE = re.compile(
    r"\bemit\b|\.emit\(|events\(\)|\bpublish\b|#\[[^\]]*event[^\]]*\]|\bevent\b",
    re.IGNORECASE,
)


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def _signal_tokens(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall(text or "") if t.lower() not in _STOPWORDS}


def _gather_source(repo: Path | None) -> str:
    """Concatenate (comment-stripped) Solidity/Rust source under *repo*."""
    if repo is None:
        return ""
    files: list[Path] = []
    for d in ("src", "contracts", "solidity", "protocol", "programs", "lib"):
        base = repo / d
        if base.is_dir():
            files.extend(sorted(base.rglob("*.sol")))
    files.extend(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )
    seen: set[Path] = set()
    texts: list[str] = []
    for f in files:
        if f in seen:
            continue
        seen.add(f)
        try:
            texts.append(f.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
    return _strip_comments("\n".join(texts))


def _item_found(spec_item: str, haystack: str) -> bool:
    """True if any code-signal token of *spec_item* appears in *haystack*."""
    toks = _signal_tokens(spec_item)
    if not toks:
        return False
    return any(re.search(rf"\b{re.escape(t)}\b", haystack) for t in toks)


def _layer_missing(layer: object, haystack: str) -> bool:
    """True if the layer is populated but at least one item is absent from code."""
    if not isinstance(layer, list):
        return False
    for raw in layer:
        item = str(raw).strip()
        if item and not _item_found(item, haystack):
            return True
    return False


def _flow_items(flow_specs: list, source: str) -> list[SpecConformanceItem]:
    """Emit one enforced/unenforced conformance item per reconstructed flow.

    Degrades cleanly: with no source to diff against (``source`` empty) or no
    populated layers, the flow is skipped so the lane keeps its prior behaviour.
    """
    items: list[SpecConformanceItem] = []
    if not source.strip():
        return items
    guards = "\n".join(ln for ln in source.splitlines() if _GUARD_RE.search(ln))
    emits = "\n".join(ln for ln in source.splitlines() if _EMIT_RE.search(ln))
    for fs in flow_specs or []:
        if not isinstance(fs, dict):
            continue
        flow = str(fs.get("flow", "")).strip()
        if not flow:
            continue
        # (layer label, spec items, code slice the layer must show up in)
        layers = (
            ("preconditions", fs.get("preconditions"), guards),
            ("state-transitions", fs.get("stateTransitions"), source),
            ("postconditions", fs.get("postconditions"), source),
            ("events", fs.get("events"), emits),
        )
        populated = 0
        missing: list[str] = []
        for label, layer, haystack in layers:
            if not [str(x).strip() for x in (layer or []) if str(x).strip()]:
                continue
            populated += 1
            if _layer_missing(layer, haystack):
                missing.append(label)
        if populated == 0:
            continue
        if missing:
            items.append(SpecConformanceItem(
                spec=flow,
                category="flow-conformance",
                status="unenforced",
                enforcedAt=[],
                reviewerPrompt=(
                    f"Flow \"{flow}\": the code does not enforce the reconstructed "
                    f"flowSpec's {', '.join(missing)} — a spec-required "
                    f"guard/write/event is missing; confirm the gap and file a "
                    f"finding if real"
                ),
                severity="high",
            ))
        else:
            items.append(SpecConformanceItem(
                spec=flow,
                category="flow-conformance",
                status="enforced",
                enforcedAt=[],
                reviewerPrompt=(
                    f"Flow \"{flow}\": code covers the reconstructed flowSpec's "
                    f"preconditions, transitions, postconditions and events — "
                    f"confirm each guard/event is semantically correct, not merely "
                    f"present"
                ),
                severity="informational",
            ))
    return items


def run_business_logic_review(
    invariants: dict | None,
    *,
    recon: dict | None = None,
    threat_model: dict | None = None,
    repo: Path | None = None,
) -> dict:
    """Build the business-logic / spec-conformance review lane.

    Reads ``invariants.json`` (documented invariants — the state-machine
    invariants live under the ``lifecycle`` category), spec-vs-code drift from
    both ``recon.json`` ``specDrift[]`` and ``threat-model.json``
    ``specDriftFindings[]``, and — the oracle of Doc 4.15 — the reconstructed
    ``threat-model.json`` ``flowSpecs[]``. When *repo* is supplied each flow is
    diffed against the code across four layers (preconditions / transitions /
    postconditions / events) and an ``enforced``/``unenforced`` conformance item
    is emitted. With no ``flowSpecs[]`` or no *repo* the lane degrades to the
    invariants-as-prompts + spec-drift behaviour. Returns a
    ``BusinessLogicReview`` payload.
    """
    invariants = invariants or {}
    recon = recon or {}
    threat_model = threat_model or {}

    inv_items = _invariant_items(invariants)
    drift_items = (
        _drift_items(recon.get("specDrift") or [])
        + _threat_drift_items(threat_model.get("specDriftFindings") or [])
    )
    # Both sources can report the same drift — keep the first per spec text.
    seen: set[str] = set()
    deduped: list[SpecConformanceItem] = []
    for it in drift_items:
        key = it.spec.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(it)
    drift_items = deduped

    flow_items = _flow_items(
        threat_model.get("flowSpecs") or [], _gather_source(repo),
    )
    # drift + unenforced flows are the real gaps → front of the list
    items = drift_items + flow_items + inv_items

    items.sort(key=lambda x: (
        -severity_rank(x.severity),
        0 if x.status in ("drift", "unenforced") else 1,
        x.spec,
    ))
    for i, item in enumerate(items, start=1):
        item.id = f"BL{i:03d}"

    if items:
        unenforced = sum(1 for it in flow_items if it.status == "unenforced")
        flow_note = (
            f", {len(flow_items)} flow(s) checked "
            f"({unenforced} unenforced)" if flow_items else ""
        )
        notes = (
            f"{len(inv_items)} documented invariant(s) to confirm and "
            f"{len(drift_items)} spec-drift gap(s) to resolve" + flow_note
        )
    else:
        notes = (
            "no invariants or spec-drift signals available; run "
            "spec-reconstruction / doc-recon --llm upstream to populate this lane"
        )

    result = BusinessLogicReview(
        items=items,
        invariantCount=len(inv_items),
        driftCount=len(drift_items),
        flowCount=len(flow_items),
        notes=notes,
    )
    return result.to_dict()
