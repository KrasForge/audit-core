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


def _as_list(value: object) -> list:
    """Coerce a JSON field to a list. A truthy non-list (int/bool from a malformed
    upstream artefact) degrades to ``[]`` rather than reaching ``for x in 5`` and
    aborting the whole lane — the framework's graceful-degradation contract. The
    ``get(k) or []`` idiom only guards *falsy* values, so it does not cover this.
    """
    return value if isinstance(value, list) else []


def _invariant_items(invariants: dict) -> list[SpecConformanceItem]:
    items: list[SpecConformanceItem] = []
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in _as_list(invariants.get(category)):
            if not isinstance(inv, dict):
                continue
            desc = str(inv.get("description", "")).strip()
            if not desc:
                continue
            related = [r for r in _as_list(inv.get("related")) if isinstance(r, str)]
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
    for d in _as_list(spec_drift):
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
    for d in _as_list(spec_drift_findings):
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

# A line that *emits* an event: Solidity ``emit``, Soroban ``events().publish``,
# a Rust ``#[..event..]`` attribute. A bare ``event`` keyword is deliberately NOT
# matched — a Solidity ``event Settled(...)`` *declaration* is not an emission, so
# counting it would let a "declared but never emitted" event satisfy the events
# layer and hide the missing-emit bug (and a variable named ``event`` would also
# false-match). Emission sites carry ``emit``/``.emit(``/``publish``/``events()``.
_EMIT_RE = re.compile(
    r"\bemit\b|\.emit\(|events\(\)|\bpublish\b|#\[[^\]]*event[^\]]*\]",
    re.IGNORECASE,
)


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def _signal_tokens(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall(text or "") if t.lower() not in _STOPWORDS}


# Directory segments whose contents are not the code under test — test suites,
# mock contracts, build output. Excluded so a mock's ``transfer``/``require`` or a
# test's fixture can't satisfy a flow's precondition/event layer and mask a real
# gap in the production code. Mirrors the ``.rs`` gather's long-standing intent.
_SKIP_DIR_SEGMENTS = frozenset({"test", "tests", "mock", "mocks", "node_modules", "target"})


def _is_test_or_dep_path(path: Path, repo: Path) -> bool:
    """Whether *path* lives under a test/mock/dependency directory of *repo*.

    Segments are checked *relative to the repo root* so a repo that itself sits
    under an ancestor named e.g. ``tests`` isn't wholly excluded.
    """
    try:
        parts = path.relative_to(repo).parts
    except ValueError:
        parts = path.parts
    return any(seg.lower() in _SKIP_DIR_SEGMENTS for seg in parts)


def _gather_source(repo: Path | None) -> str:
    """Concatenate (comment-stripped) Solidity/Rust source under *repo*."""
    if repo is None:
        return ""
    files: list[Path] = []
    for d in ("src", "contracts", "solidity", "protocol", "programs", "lib"):
        base = repo / d
        if base.is_dir():
            files.extend(
                p for p in sorted(base.rglob("*.sol"))
                if not _is_test_or_dep_path(p, repo)
            )
    files.extend(
        p for p in repo.rglob("*.rs")
        if not _is_test_or_dep_path(p, repo)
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


def _as_spec_list(value: object) -> list[str]:
    """Coerce a flowSpec layer to a list of non-empty spec strings.

    A bare string is a single spec item (``"caller is owner"`` → one item, not the
    per-character list ``for x in value`` would yield and count as four "present"
    items); a non-list/str value degrades to ``[]``. Without this a scalar layer is
    silently treated as populated-and-enforced and a truthy non-iterable (int) aborts
    the whole lane at ``for x in 5``.
    """
    if isinstance(value, str):
        s = value.strip()
        return [s] if s else []
    if isinstance(value, list):
        return [s for s in (str(x).strip() for x in value) if s]
    return []


def _layer_missing(items: list[str], haystack: str) -> bool:
    """True if any *checkable* spec item in the layer is absent from the code.

    An item whose signal tokens are all stopwords/operators (e.g. ``"amount > 0"``
    or ``"caller is the user"``, which tokenise to nothing) is *un-checkable*, not
    missing: there is no code token to search for, so its absence is not evidence
    the guard is absent. Such items are skipped rather than flagging the whole flow
    ``unenforced``/``high`` — which would false-positive on extremely common spec
    prose against code that does enforce the check.
    """
    for item in items:
        if not _signal_tokens(item):
            continue
        if not _item_found(item, haystack):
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
            spec_items = _as_spec_list(layer)
            if not spec_items:
                continue
            populated += 1
            if _layer_missing(spec_items, haystack):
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
    invariants = invariants if isinstance(invariants, dict) else {}
    recon = recon if isinstance(recon, dict) else {}
    threat_model = threat_model if isinstance(threat_model, dict) else {}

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
            "spec-reconstruction / doc-recon upstream to populate this lane"
        )

    result = BusinessLogicReview(
        items=items,
        invariantCount=len(inv_items),
        driftCount=len(drift_items),
        flowCount=len(flow_items),
        notes=notes,
    )
    return result.to_dict()
