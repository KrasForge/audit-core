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
    """Coerce *value* to a list without char-iterating a string or crashing.

    A truthy non-iterable (``specDrift: 5``) or a bare string degrades to an
    empty list rather than blowing up the ``for`` loop that consumes it. (#1920)
    """
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _as_spec_list(value: object) -> list[str]:
    """Coerce a flowSpec layer to a list of non-empty spec-item strings.

    A layer supplied as a bare string (``preconditions: "caller must be owner"``)
    becomes a single item rather than being char-iterated and then counted
    "populated" with zero real checking; anything non-string/list degrades to
    ``[]``. (#1920)
    """
    if isinstance(value, str):
        s = value.strip()
        return [s] if s else []
    if isinstance(value, list):
        seq: list = value
    elif isinstance(value, tuple):
        seq = list(value)
    else:
        return []
    return [str(x).strip() for x in seq if str(x).strip()]


def _invariant_items(invariants: dict) -> list[SpecConformanceItem]:
    items: list[SpecConformanceItem] = []
    if not isinstance(invariants, dict):
        return items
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


def _drift_items(spec_drift: object) -> list[SpecConformanceItem]:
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


def _threat_drift_items(spec_drift_findings: object) -> list[SpecConformanceItem]:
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

# A line that *emits* an event (Solidity ``emit``, Soroban ``events().publish``,
# a Rust ``#[..event..]`` attribute). The bare ``event`` keyword is deliberately
# excluded: it matched a Solidity ``event Settled(...)`` *declaration*, so a
# declared-but-never-emitted event wrongly satisfied the events layer. (#1920)
_EMIT_RE = re.compile(
    r"\bemit\b|\.emit\(|events\(\)|\bpublish\b|#\[[^\]]*event[^\]]*\]",
    re.IGNORECASE,
)


def _strip_comments(text: str) -> str:
    """Strip comments *and* string/char literals from *text*.

    Identifier-looking tokens inside a literal — ``require(x, "totalShares must
    grow")`` — are prose, not code presence, so they must not count when a
    flowSpec item is matched against the source. (#1920)
    """
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', ' "" ', text)
    # Only a *complete one-character* literal ('a', '\n', '\'') — not any pair of
    # apostrophes. Rust lifetimes (`<'a>`, `&'a T`, `<'info>`) are unpaired, so
    # the greedy rule treated two of them as delimiters and blanked everything
    # between — deleting guards, emits and braces (across file boundaries, since
    # this runs on the joined text) and fabricating `unenforced`/high
    # flow-conformance items against code that does enforce the spec. (#2360)
    text = re.sub(r"'(?:\\.|[^'\\\n])'", " '' ", text)
    return text


def _signal_tokens(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall(text or "") if t.lower() not in _STOPWORDS}


# Directory segments (relative to the repo root) that hold non-production
# Solidity/Rust — tests, mocks/fixtures, vendored/build dependencies, and the
# framework's own ``audit-output``/``audit-core`` trees (a phase-6 exploit
# scaffold ``.sol`` written under ``audit-output/`` must not be scanned as
# production source and satisfy a real flow). A mock's ``require``/``emit``/token
# must not be able to satisfy a *production* flow, so these are excluded — at any
# path depth — from the source gathered for the flow diff. (#1920)
_EXCLUDED_DIRS = frozenset({
    "test", "tests", "testing",
    "mock", "mocks", "__mocks__",
    "fixture", "fixtures",
    "node_modules", "vendor", "dependencies", "deps",
    "target", "out", "artifacts", "cache", "coverage", "build", ".git",
    "script", "scripts", "examples", "example",
    "audit-output", "audit-core",
})

# Foundry-style dependency dirs (``lib``/``libs``/``libraries``) hold vendored
# third-party code *only* when they sit at the repo root — a top-level ``lib/`` is
# deps, but ``src/libraries/`` (Uniswap-style TickMath/FullMath) is production
# internal code that must be kept. So, unlike ``_EXCLUDED_DIRS``, these are
# excluded only at ``rel_parts[0]`` (the top level), never at any depth. (#1920)
_ROOT_DEP_DIRS = frozenset({"lib", "libs", "libraries"})


def _is_test_or_mock_file(name: str) -> bool:
    """True for a file whose *name* marks it as test/mock (not production)."""
    low = name.lower()
    return (
        ".t.sol" in low
        or ".test." in low
        or "mock" in low
        or low.startswith("test")
        or low.endswith("_test.rs")
    )


def _gather_source(repo: Path | None) -> str:
    """Concatenate (comment/literal-stripped) production Solidity/Rust source.

    Recursively globs ``*.sol`` and ``*.rs`` under *repo* — so contracts under a
    monorepo's ``packages/*/src`` or a non-standard top-level dir are still
    found — while excluding test/mock/dependency directories (relative to the
    repo root) and test/mock filenames. (#1920)
    """
    if repo is None:
        return ""
    seen: set[Path] = set()
    texts: list[str] = []
    for pattern in ("*.sol", "*.rs"):
        for f in sorted(repo.rglob(pattern)):
            try:
                rel_parts = f.relative_to(repo).parts
            except ValueError:
                rel_parts = f.parts
            if any(seg.lower() in _EXCLUDED_DIRS for seg in rel_parts):
                continue
            # Exclude a *top-level* Foundry ``lib/`` deps dir but keep an internal
            # ``src/libraries/`` — the root-dep dirs are only deps at depth 0. (#1920)
            if len(rel_parts) > 1 and rel_parts[0].lower() in _ROOT_DEP_DIRS:
                continue
            if _is_test_or_mock_file(f.name):
                continue
            if f in seen:
                continue
            seen.add(f)
            try:
                texts.append(f.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                continue
    return _strip_comments("\n".join(texts))


def _function_body(source: str, name: str) -> str | None:
    """Best-effort extraction of the body of function *name* from *source*.

    Matches Solidity ``function name(`` and Rust ``fn name(`` and returns the
    brace-delimited body, giving the flow diff per-function locality so a guard
    in an unrelated function can't satisfy this flow's precondition. Returns
    ``None`` when the function can't be located, so the caller falls back to the
    whole-source haystack. (#1920)
    """
    if not name:
        return None
    # Accept only a declaration that HAS a body. The first match used to win
    # even when it was a bodyless interface/abstract declaration
    # (`interface IVault { function deposit(uint256) external; }`), and brace
    # matching then started at the *next* `{` — returning an unrelated enclosing
    # body. That defeats the per-function locality guarantee (#1920) whenever an
    # interface declares the flow's function, so a completely unguarded,
    # eventless implementation was reported `enforced`/`informational`. (#2362)
    brace = -1
    for m in re.finditer(rf"\b(?:function|fn)\s+{re.escape(name)}\b", source):
        candidate = source.find("{", m.end())
        semi = source.find(";", m.end())
        if candidate == -1:
            continue
        if semi != -1 and semi < candidate:
            continue  # bodyless declaration — keep looking for the real one
        brace = candidate
        break
    if brace == -1:
        return None
    depth = 0
    for i in range(brace, len(source)):
        c = source[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1:i]
    return source[brace + 1:]


def _item_found(spec_item: str, haystack: str) -> bool:
    """True if any code-signal token of *spec_item* appears in *haystack*."""
    toks = _signal_tokens(spec_item)
    if not toks:
        return False
    return any(re.search(rf"\b{re.escape(t)}\b", haystack) for t in toks)


def _layer_missing(layer: object, haystack: str) -> bool:
    """True if the layer is populated but at least one *checkable* item is absent.

    An item made only of stopwords/operators (``"amount > 0"``, ``"caller is the
    user"``) tokenises to nothing — it is *un-checkable*, not *missing*, so it is
    skipped rather than marking the whole flow unenforced/high. (#1920)
    """
    if not isinstance(layer, list):
        return False
    for raw in layer:
        item = str(raw).strip()
        if not item:
            continue
        if not _signal_tokens(item):
            continue  # un-checkable ≠ missing
        if not _item_found(item, haystack):
            return True
    return False


def _flow_items(flow_specs: object, source: str) -> list[SpecConformanceItem]:
    """Emit one enforced/unenforced conformance item per reconstructed flow.

    Degrades cleanly: with no source to diff against (``source`` empty) or no
    populated layers, the flow is skipped so the lane keeps its prior behaviour.
    """
    items: list[SpecConformanceItem] = []
    if not source.strip():
        return items
    guards = "\n".join(ln for ln in source.splitlines() if _GUARD_RE.search(ln))
    emits = "\n".join(ln for ln in source.splitlines() if _EMIT_RE.search(ln))
    for fs in _as_list(flow_specs):
        if not isinstance(fs, dict):
            continue
        flow = str(fs.get("flow", "")).strip()
        if not flow:
            continue
        # Per-function locality: when the flow name maps to a function, diff each
        # layer against *that function's* body only, so a guard/emit in an
        # unrelated function can't satisfy this flow. Falls back to the whole
        # source when the function can't be located. (#1920)
        body = _function_body(source, flow)
        if body is not None:
            local_source = body
            local_guards = "\n".join(
                ln for ln in body.splitlines() if _GUARD_RE.search(ln)
            )
            local_emits = "\n".join(
                ln for ln in body.splitlines() if _EMIT_RE.search(ln)
            )
        else:
            local_source, local_guards, local_emits = source, guards, emits
        # (layer label, spec items, code slice the layer must show up in). Each
        # layer is coerced so a bare-string layer is one item, not char-iterated.
        layers = (
            ("preconditions", _as_spec_list(fs.get("preconditions")), local_guards),
            ("state-transitions", _as_spec_list(fs.get("stateTransitions")),
             local_source),
            ("postconditions", _as_spec_list(fs.get("postconditions")),
             local_source),
            ("events", _as_spec_list(fs.get("events")), local_emits),
        )
        populated = 0
        missing: list[str] = []
        for label, layer, haystack in layers:
            if not layer:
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
    # Guard truthy non-dict inputs (a list/scalar) so ``.get`` can't crash. (#1920)
    invariants = invariants if isinstance(invariants, dict) else {}
    recon = recon if isinstance(recon, dict) else {}
    threat_model = threat_model if isinstance(threat_model, dict) else {}

    inv_items = _invariant_items(invariants)
    drift_items = (
        _drift_items(recon.get("specDrift"))
        + _threat_drift_items(threat_model.get("specDriftFindings"))
    )
    # Both sources can report the same drift — dedup per spec text, keeping the
    # *higher* severity so a threat-model finding is not shadowed by a lower
    # recon one (or vice versa). First-seen order is otherwise preserved. (#1920)
    by_key: dict[str, SpecConformanceItem] = {}
    order: list[str] = []
    for it in drift_items:
        key = it.spec.strip().lower()
        if key not in by_key:
            by_key[key] = it
            order.append(key)
        elif severity_rank(it.severity) > severity_rank(by_key[key].severity):
            by_key[key] = it
    drift_items = [by_key[k] for k in order]

    flow_items = _flow_items(
        threat_model.get("flowSpecs"), _gather_source(repo),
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
