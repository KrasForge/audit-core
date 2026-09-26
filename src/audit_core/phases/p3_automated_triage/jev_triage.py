"""Phase 3 typed-model (Jev) questions, states and helpers. (#3715)

Phase 3 is where the pipeline decides which static-analysis hits are bugs, and
until now nothing in it asked. The bucket was a risk-cluster substring or a
critical-file-and-severity test; the style/gas split was ~35 detector-name
substrings (#3583); the dedup key a line window and a hand-kept shape table
(#1935, #1051). ``docs/jev-integration.md`` §3.3 lists the nineteen decision
points; this module is the one place their questions are worded and their
states assembled, so the triage shells (``run_triage_workflow``,
``run_cross_referencing``, ``run_fp_classification``, …) ask the SAME
question over the SAME state and one answer can feed several of them.

The contract every consumer here keeps (§2.3):

* **A ranking signal, never a verdict.** A probability joins the existing
  signals; it never sets ``matchesRiskCluster``, ``status`` or ``recordKind``.
  The one bucket rule it takes part in is agreement: a heuristic promotion
  stands only when the true-positive probability agrees with it (3.8), because
  promotion is the one triage decision nothing downstream undoes (#2595).
* **The heuristic stays beside it** as ``heuristicValue``, and every
  model-origin value carries ``jevDecisionId`` (``**answer.provenance()``).
* **No key, no change.** Every helper returns ``None`` / ``{}`` when the model
  did not answer, and every consumer's no-key path is the code that ran
  before; the model fields are written only when an answer exists.

Every threshold below is a PROVISIONAL default until it is measured on
bugbench (Web3Bugs) at τ ∈ {0.3, 0.5, 0.7} (§2.7). None of them has been
measured yet; they are named so the measurement has one place to land.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from audit_core.jev import (
    DEFAULT_CHOICE_CONFIDENCE,
    STATE_CAP_CHARS,
    Choice,
    JevAnswer,
    JevResult,
    JevSession,
    Noul,
    Question,
    Score,
)

PHASE = "p3"
P3_DIR = "p3_automated_triage"

# ── thresholds (provisional until measured on bugbench, §2.7) ──────────────

#: 3.8: a heuristic promotion to ``confirmedLeads`` stands only when the
#: true-positive probability is at least this. Provisional default until
#: measured on bugbench at τ ∈ {0.3, 0.5, 0.7}.
TP_THRESHOLD = 0.5
#: 3.7: at or above this the row is read as style/gas. Provisional.
STYLE_GAS_THRESHOLD = 0.5
#: 3.7 / 3.9: how much a style/gas probability lowers a suspicious item's
#: confidence (``conf *= 1 - STYLE_GAS_PENALTY * p``). Provisional.
STYLE_GAS_PENALTY = 0.5
#: 3.6: a test-path or known-FP-rule dismissal stands only when the
#: "known benign pattern?" probability is at least this. Provisional.
BENIGN_THRESHOLD = 0.7
#: 3.1 / 3.4: a Choice overrides the lookup only at or above this confidence.
#: Provisional (the client's default).
SEVERITY_CONFIDENCE = DEFAULT_CHOICE_CONFIDENCE
CATEGORY_CONFIDENCE = DEFAULT_CHOICE_CONFIDENCE
#: 3.5: two hits merge when "same defect?" is at least this. Provisional.
SAME_DEFECT_THRESHOLD = 0.5
#: 3.9: the weight of the 3.8 probability in ``SuspiciousItem.confidence``
#: (the rest is the additive-stack value). Provisional.
SUSPICIOUS_TP_WEIGHT = 0.5
#: 3.10: a (finding, threat item) pairing counts toward promotion only at or
#: above this. Provisional.
THREAT_PAIR_THRESHOLD = 0.5
#: 3.11: weights of the 3.8 probability and the strongest 3.10 pairing in the
#: cross-reference confidence. Provisional, and the issue's acceptance is that
#: they are CHOSEN on bugbench; these only make the combination well-defined.
XREF_TP_WEIGHT = 0.6
XREF_PAIR_WEIGHT = 0.4
#: 3.12 / 3.13: a context or flow-spec FP dismissal stands only at or above
#: this. Provisional.
CONTEXT_FP_THRESHOLD = 0.7
FLOW_SPEC_THRESHOLD = 0.7
#: 3.3: a finding whose file's "is this audited target code?" probability is
#: below this is dropped as out of scope. Provisional.
SCOPE_THRESHOLD = 0.5
#: 3.2: a protocol-category bucket is active at or above this. Provisional.
CATEGORY_BUCKET_THRESHOLD = 0.5
#: 3.14: the ``truePositive(F, likely)`` fact is emitted at or above this.
#: Provisional.
CORRELATION_TP_THRESHOLD = TP_THRESHOLD
#: 3.16: invariant / attack-tree-leaf pairings count at or above this.
#: Provisional.
INVARIANT_PAIR_THRESHOLD = 0.5
LEAF_PAIR_THRESHOLD = 0.5
#: 3.18: a known-exploit match keeps a confidence above ``low`` only when the
#: precondition probability is at least this. Provisional.
EXPLOIT_PRECONDITION_THRESHOLD = 0.5

#: Source lines either side of a finding's line in its snippet.
SNIPPET_RADIUS = 6
#: Lines apart two hits in one file may be and still be asked "same defect?"
#: — the correlation line bucket, so no pair the heuristic could group is left
#: unasked. Pairs are asked nearest-first, up to the cap.
PAIR_WINDOW = 50
MAX_PAIRS_PER_FILE = 120
#: A state is split into several requests before it reaches the client's cap,
#: never truncated. Leaves room for the question names and the redaction pass.
_STATE_BUDGET = int(STATE_CAP_CHARS * 0.8)

SEVERITY_LABELS: dict[str, str] = {
    "critical": "direct, unconditional loss or permanent freeze of funds",
    "high": "loss or freeze of funds under realistic conditions",
    "medium": "limited loss, or a broken core function, under specific conditions",
    "low": "minor impact, or a very unlikely precondition",
    "informational": "no security impact (style, gas, documentation)",
}
#: Choice label → the canonical Title-case ladder ``standard_static_analyzers``
#: and the p3 severity rank speak.
SEVERITY_CANON = {k: k.title() for k in SEVERITY_LABELS}


# ── small pure helpers ──────────────────────────────────────────────────────


def jev_root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for a p3 ``output_dir`` (the ``p3_*`` dir)."""
    if output_dir is None:
        return None
    p = Path(output_dir)
    return p.parent if p.name == P3_DIR else p


def resolve_repo(repo: Path | str | None, output_dir: Path | str | None) -> Path | None:
    """The target repo: *repo* when given, else the one the output tree names.

    A p3 step that was never handed the repo can still find the source: the
    default output dir is ``<repo>-audit-output`` beside it (#3509), a legacy
    run keeps ``<repo>/audit-output``, and ``scope.json`` may name a local
    ``target.repository``. ``None`` when none resolves: the state is then built
    from the finding record alone.
    """
    if repo is not None:
        return Path(repo)
    root = jev_root(output_dir)
    if root is None:
        return None
    try:
        scope = json.loads((root / "p0_scoping" / "scope.json").read_text(encoding="utf-8"))
        cand = Path(str(((scope or {}).get("target") or {}).get("repository") or ""))
        if str(cand) not in ("", ".") and cand.is_dir():
            return cand
    except (OSError, ValueError, AttributeError):
        pass
    if root.name.endswith("-audit-output"):
        cand = root.with_name(root.name[: -len("-audit-output")])
        if cand.is_dir():
            return cand
    if root.name == "audit-output" and root.parent.is_dir():
        return root.parent
    return None


def rel_path(repo: Path | None, file: str) -> str:
    """*file* relative to *repo* when it lies under it, POSIX-separated."""
    text = str(file or "").replace("\\", "/")
    if repo is not None:
        try:
            return Path(text).resolve().relative_to(Path(repo).resolve()).as_posix() \
                if Path(text).is_absolute() else text
        except (ValueError, OSError):
            return text
    return text


def _read(repo: Path | None, file: str) -> str | None:
    p = Path(str(file or ""))
    if not p.is_absolute() and repo is not None:
        p = repo / p
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def snippet(repo: Path | None, file: str, line: int, radius: int = SNIPPET_RADIUS) -> str:
    """``file:line`` ± *radius* lines, numbered, or ``""`` when unreadable."""
    text = _read(repo, file)
    if text is None or not line:
        return ""
    lines = text.splitlines()
    lo, hi = max(1, int(line) - radius), min(len(lines), int(line) + radius)
    return "\n".join(f"{n}: {lines[n - 1]}" for n in range(lo, hi + 1))


def function_of(repo: Path | None, file: str, line: int) -> dict:
    """The function enclosing ``file:line`` with its contract context, or ``{}``."""
    if not file or not line:
        return {}
    from audit_core.jev_state import function_state

    st = function_state(repo, file, int(line))
    if st.get("skippedReason") or not st.get("function"):
        return {}
    return st


def finding_view(repo: Path | None, f: Mapping[str, Any], fid: str) -> dict:
    """What the model sees of one finding: detector, rationale, line, snippet."""
    view = {
        "id": fid,
        "detector": str(f.get("detector") or ""),
        "tool": str(f.get("tool") or ""),
        "line": int(f.get("line") or 0),
        "severity": str(f.get("severity") or ""),
        "description": str(f.get("description") or f.get("reason") or "")[:1500],
        "snippet": snippet(repo, str(f.get("file") or ""), int(f.get("line") or 0)),
    }
    for k in ("rule", "matchedRule"):
        if f.get(k):
            view[k] = str(f[k])
    return view


def file_state(repo: Path | None, file: str, views: list[dict],
               extra: Mapping[str, Any] | None = None) -> dict:
    """One file's findings with the bodies of the functions they sit in.

    Each body is sent once however many findings sit in it (§2.2), and the
    contract context once per file.
    """
    functions: dict[str, str] = {}
    context: dict = {}
    for v in views:
        fn = function_of(repo, file, v.get("line") or 0)
        if not fn:
            continue
        v["function"] = fn.get("name", "")
        functions.setdefault(str(fn.get("name", "")), str(fn.get("function", "")))
        if not context:
            context = dict(fn.get("contract_context") or {})
    state: dict[str, Any] = {"file": rel_path(repo, file), "findings": views}
    if functions:
        state["functions"] = functions
    if context:
        state["contract_context"] = context
    for k, v in (extra or {}).items():
        state[k] = v
    return state


def _size(obj: Any) -> int:
    return len(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str))


def chunk(items: Sequence[Any], build: Any, budget: int = _STATE_BUDGET) -> list[list[Any]]:
    """Split *items* so ``build(chunk)`` stays under *budget* characters.

    A state over the client's cap is refused, never truncated; splitting the
    findings of one large file into several requests keeps every finding
    answerable. A single item over budget still goes alone and is refused with
    the client's ``skippedReason``.
    """
    out: list[list[Any]] = []
    cur: list[Any] = []
    for it in items:
        trial = [*cur, it]
        if cur and _size(build(trial)) > budget:
            out.append(cur)
            cur = [it]
        else:
            cur = trial
    if cur:
        out.append(cur)
    return out


# ── questions ───────────────────────────────────────────────────────────────


def true_positive_q(fid: str) -> Noul:
    """3.8: the true-positive Noul."""
    return Noul(
        f"Finding {fid}: does the code at this line have the defect the detector "
        f"reports, so that it is a real bug rather than a false positive? Judge "
        f"from the snippet and the enclosing function, not from the detector name.",
        true="The reported defect is present in this code.",
        false="The code does not have the reported defect, or it is guarded.",
    )


def style_gas_q(fid: str) -> Noul:
    """3.7: style / gas / QA with no security consequence."""
    return Noul(
        f"Finding {fid}: is this a style, gas or QA observation with no security "
        f"consequence?",
        true="Style, gas, naming, documentation or QA only.",
        false="It can affect the security of funds, access or availability.",
    )


def severity_q(fid: str) -> Choice:
    """3.1: severity on the canonical five-level ladder."""
    return Choice(
        f"Finding {fid}: if the reported issue is real, how severe is it?",
        SEVERITY_LABELS,
    )


def dasp_q(fid: str, labels: Sequence[str]) -> Choice:
    """3.4: the DASP-10 category."""
    return Choice(
        f"Finding {fid}: which vulnerability category does the reported issue "
        f"belong to? Judge from the description and the code, not the detector name.",
        {lb: None for lb in labels},
    )


def benign_q(fid: str, rule: str) -> Noul:
    """3.6: known benign pattern (test/mock code, or the documented safe form)."""
    return Noul(
        f"Finding {fid}: is this a known benign pattern, either test or mock code, "
        f"or the documented safe form of this rule: {rule!r}?",
        true="Benign: test/mock code or the documented safe form.",
        false="Not benign: audited code, or the unsafe form of the pattern.",
    )


def same_defect_q(a: str, b: str) -> Noul:
    """3.5: do two hits report the same defect?"""
    return Noul(
        f"Do findings {a} and {b} report the same defect (one root cause at one "
        f"site), so that fixing one fixes the other?",
    )


def threat_pair_q(fid: str, kind: str, item: str) -> Noul:
    """3.10: does the finding threaten this threat-model item?"""
    return Noul(
        f"Finding {fid}: does it threaten the {kind} {item!r}? Answer about this "
        f"finding's code, not about the bug class in general.",
    )


# ── answers → artifact fields ───────────────────────────────────────────────


def prov(answer: JevAnswer | None, **extra: Any) -> dict:
    """``**answer.provenance()`` plus *extra*, or ``{}`` for no answer."""
    if answer is None:
        return {}
    return {**answer.provenance(), **extra}


def reasoning_line(answer: JevAnswer) -> str:
    """The fixed, machine-readable 3.19 line for ``llmReasoning``."""
    p = answer.probability if answer.probability is not None else float(answer.value)
    return f"jev {answer.decisionId} p={float(p):.4f} model={answer.modelVersion}"


_REASONING_RE = re.compile(r"^jev JEV-[0-9a-f]{12} p=[0-9.]+ model=.*$")


def merge_reasoning(existing: str, answer: JevAnswer | None) -> str:
    """``llmReasoning`` with the model line first and any agent text kept. (#3850)

    Never clobbers: an agent's reasoning is appended after the model line, and
    a re-run replaces only the previous model line.
    """
    if answer is None:
        return existing
    rest = [ln for ln in str(existing or "").splitlines() if not _REASONING_RE.match(ln)]
    return "\n".join([reasoning_line(answer), *rest]).rstrip("\n")


def strip_reasoning(text: str) -> str:
    """*text* without the model line: for consumers that match on prose."""
    return "\n".join(ln for ln in str(text or "").splitlines()
                     if not _REASONING_RE.match(ln))


def jev_row_fields(row: Any) -> dict:
    """The Jev fields of a triage row, to carry when a stage rebuilds it."""
    out = {}
    for k in ("jevProbability", "jevDecisionId", "jevSignals", "heuristicValue"):
        v = getattr(row, k, None) if not isinstance(row, Mapping) else row.get(k)
        if v not in (None, "", {}, []):
            out[k] = v
    return out


def skip_note(results: Iterable[JevResult], what: str) -> str:
    """One strict-mode sentence for the items the model skipped, or ``""``.

    Written only when the model was enabled (a no-key run records nothing, so
    its output stays byte-identical).
    """
    reasons: dict[str, int] = {}
    for r in results:
        if r is not None and not r.ok and r.skippedReason:
            reasons[r.skippedReason] = reasons.get(r.skippedReason, 0) + 1
    if not reasons:
        return ""
    worst = max(reasons.items(), key=lambda kv: kv[1])
    n = sum(reasons.values())
    return (f"Jev did not answer {n} {what} request(s); the heuristic value stands "
            f"for those. Most common reason: {worst[0]}")


def ask_file_groups(
    js: JevSession,
    groups: Sequence[tuple[dict, Mapping[str, Question], str]],
) -> list[JevResult]:
    """``ask_many`` over (state, questions, consumer) triples, in input order."""
    if not groups:
        return []
    return js.ask_many([(s, q) for s, q, _ in groups],
                       consumers=[c for _, _, c in groups])


def score_levels(n: int) -> list[str]:
    return [f"level-{i}" for i in range(n)]


__all__ = [
    "BENIGN_THRESHOLD", "CATEGORY_BUCKET_THRESHOLD", "CATEGORY_CONFIDENCE",
    "CONTEXT_FP_THRESHOLD", "CORRELATION_TP_THRESHOLD", "EXPLOIT_PRECONDITION_THRESHOLD",
    "FLOW_SPEC_THRESHOLD", "INVARIANT_PAIR_THRESHOLD", "LEAF_PAIR_THRESHOLD",
    "MAX_PAIRS_PER_FILE", "PAIR_WINDOW", "SAME_DEFECT_THRESHOLD", "SCOPE_THRESHOLD",
    "SEVERITY_CANON", "SEVERITY_CONFIDENCE", "SEVERITY_LABELS", "SNIPPET_RADIUS",
    "STYLE_GAS_PENALTY", "STYLE_GAS_THRESHOLD", "SUSPICIOUS_TP_WEIGHT",
    "THREAT_PAIR_THRESHOLD", "TP_THRESHOLD", "XREF_PAIR_WEIGHT", "XREF_TP_WEIGHT",
    "Score", "benign_q", "chunk", "dasp_q", "file_state", "finding_view",
    "function_of", "jev_root", "jev_row_fields", "merge_reasoning", "prov",
    "reasoning_line", "rel_path", "resolve_repo", "same_defect_q", "severity_q",
    "skip_note", "snippet", "strip_reasoning", "style_gas_q", "threat_pair_q",
    "true_positive_q",
]
