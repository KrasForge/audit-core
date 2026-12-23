"""Phase 3 consumers of the typed-decision model (Jev). (#3715)

Every function here runs only when :func:`audit_core.jev.enabled` is true; the
producers call them behind that gate, so a run without ``TYPESAFE_API_KEY``
takes exactly the code path it took before this module existed and writes the
same bytes. Each consumer follows the pattern of ``openwiki/integrations/jev.md``
§2.8:

* the heuristic runs first, unchanged, and its value is kept beside the answer
  as ``heuristicValue``;
* every question about one state goes in one request: the static-analysis hits
  of one file are one state, and the questions about all of them, and about
  every pair of them, ride in that one request;
* a low-confidence answer lands as ``unknown`` and changes nothing;
* a probability is a ranking signal. It may reorder a queue, set a confidence,
  veto a keyword match, or fill a blank. The confirmed bucket needs the
  existing promotion signals and the answer to agree: a ``no`` from the
  true-positive Noul holds a heuristic promotion back, but no answer promotes a
  row the heuristics did not.

The weights that combine a probability with the heuristic signals
(:data:`TP_WEIGHT`, :data:`STYLE_DAMPING`, :data:`XREF_TP_WEIGHT`) are
provisional: §2.7 says nothing gets a trusted weight until bugbench has measured
it, and ``bugbench --jev-field`` (#3879) is where that happens. They are module
constants so the measurement can replace them in one place.

The question wordings live here, or in :mod:`audit_core.jev_questions` when a
later phase reads the same answer (the true-positive Noul).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core import jev, jev_questions
from audit_core.jev import Choice, Noul, Question, Score

PHASE = "p3"
SA = "p3_automated_triage/static-analysis.json"
TRIAGE = "p3_automated_triage/triage.json"

#: Lines either side of a flagged line that a finding's snippet carries.
SNIPPET_RADIUS = 8

#: A chunk of one file's findings is sent while its state stays under this.
_STATE_BUDGET = int(jev.MAX_STATE_CHARS * 0.85)

#: Longest description carried per finding. A description is the detector's
#: prose; the code is in the snippet and the function body.
_DESCRIPTION_CAP = 600

#: Provisional weights (§2.7). ``TP_WEIGHT`` is the share of a suspicious
#: item's confidence the true-positive probability takes; ``STYLE_DAMPING``
#: how far a confident style/gas answer pulls it down; ``XREF_TP_WEIGHT`` the
#: true-positive share of a cross-referenced confidence, the rest being the
#: strongest threat pairing.
TP_WEIGHT = 0.5
STYLE_DAMPING = 0.5
XREF_TP_WEIGHT = 0.5


def _clip(v: float) -> float:
    return round(min(max(float(v), 0.0), 1.0), 4)


def finding_ref(f: Mapping | Any) -> str:
    """``file:line:detector`` of a finding dict or a triage row."""
    get = f.get if isinstance(f, Mapping) else (lambda k, d=None: getattr(f, k, d))
    return f"{get('file', '') or ''}:{get('line', 0) or 0}:{get('detector', '') or ''}"


# ── the per-file finding state ─────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Entry:
    """One finding as the state lists it, under a request-local key."""

    key: str
    file: str
    line: int
    detector: str = ""
    tool: str = ""
    severity: str = ""
    description: str = ""


@dataclass
class FileBatch:  # mutable builder: questions are added per consumer, then sent
    """Every finding of one file and every question about them."""

    file: str
    entries: dict[str, Entry] = field(default_factory=dict)
    #: name -> (question, consumer, the entry keys it is about)
    questions: dict[str, tuple[Question, str, tuple[str, ...]]] = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def add(self, name: str, q: Question, consumer: str, keys: Iterable[str]) -> None:
        self.questions[name] = (q, consumer, tuple(keys))


def _resolve(repo: Path | str | None, file: str) -> Path | None:
    if repo is None or not file:
        return None
    p = Path(file)
    if p.is_absolute():
        return p if p.is_file() else None
    cand = Path(repo) / file
    return cand if cand.is_file() else None


def _entry_view(e: Entry, source: str | None) -> tuple[dict, str, str, str]:
    """``(entry dict, function name, function body, contract)`` for one entry."""
    from audit_core.source_bodies import function_at_line

    view: dict[str, Any] = {"id": e.key, "detector": e.detector, "line": e.line}
    if e.tool:
        view["tool"] = e.tool
    if e.severity:
        view["severity"] = e.severity
    if e.description:
        view["description"] = e.description[:_DESCRIPTION_CAP]
    name = body = contract = ""
    if source is not None and e.line > 0:
        lines = source.split("\n")
        lo, hi = max(1, e.line - SNIPPET_RADIUS), min(len(lines), e.line + SNIPPET_RADIUS)
        view["snippet"] = "\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1))
        loc = function_at_line(source, e.line)
        if loc is not None:
            from audit_core.jev_state import _enclosing_contract

            name, decl, _b, close = loc
            body = source[decl:close + 1]
            enc = _enclosing_contract(source, decl)
            contract = enc[0] if enc else ""
            view["function"] = f"{contract}.{name}" if contract else name
    return view, (f"{contract}.{name}" if contract else name), body, contract


def _contract_skeleton(source: str, contract: str) -> str:
    from audit_core.jev_state import _contract_context, _enclosing_contract

    for m in re.finditer(rf"\b(?:abstract\s+contract|contract|library)\s+{re.escape(contract)}\b",
                         source):
        enc = _enclosing_contract(source, m.end())
        if enc and enc[0] == contract:
            return _contract_context(source, m.end())
    return ""


def _size(obj: Any) -> int:
    import json

    return len(json.dumps(obj, default=str))


def build_requests(
    repo: Path | str | None, batches: Iterable[FileBatch],
) -> list[tuple[dict, dict[str, Question], dict[str, str]]]:
    """The ``(state, questions, consumers)`` requests for *batches*. Pure but for reads.

    One file is one state: its findings (each with a snippet), the bodies of
    the functions they sit in (each once), and the skeletons of the contracts
    those functions belong to. A file whose state is over the budget is split
    into chunks of findings, and a question is sent with the chunk that holds
    every finding it is about; a pair split across two chunks is not asked,
    which its consumer reads as "no answer". A file that cannot be read is not
    asked about: a true-positive answer about code the model never saw would
    read as one about the code.
    """
    out: list[tuple[dict, dict[str, Question], dict[str, str]]] = []
    for b in batches:
        if not b.questions:
            continue
        path = _resolve(repo, b.file)
        if path is None:
            continue
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        views: list[tuple[str, dict, str, str, str]] = []
        for key, e in b.entries.items():
            view, fname, body, contract = _entry_view(e, source)
            views.append((key, view, fname, body, contract))
        chunks: list[dict] = []
        cur: dict = {}
        for _key, view, fname, body, contract in views:
            add = _size(view) + (len(body) if fname and fname not in cur.get("functions", {}) else 0)
            if cur and _size(cur) + add > _STATE_BUDGET:
                chunks.append(cur)
                cur = {}
            if not cur:
                cur = {"file": b.file, "findings": [], "functions": {}, "contracts": {}, **b.extra}
            cur["findings"].append(view)
            if fname and body:
                cur["functions"].setdefault(fname, body)
            if contract and contract not in cur["contracts"]:
                skel = _contract_skeleton(source, contract)
                if skel and _size(cur) + len(skel) <= _STATE_BUDGET:
                    cur["contracts"][contract] = skel
        if cur:
            chunks.append(cur)
        for chunk in chunks:
            keys = {v["id"] for v in chunk["findings"]}
            qs = {n: q for n, (q, _c, ks) in b.questions.items() if set(ks) <= keys}
            if not qs:
                continue
            cons = {n: b.questions[n][1] for n in qs}
            if not chunk["functions"]:
                chunk.pop("functions")
            if not chunk["contracts"]:
                chunk.pop("contracts")
            out.append((chunk, qs, cons))
    return out


def ask_batches(
    repo: Path | str | None, batches: Iterable[FileBatch], *,
    output_dir: Path | str | None, session: jev.Session | None = None,
) -> dict[str, jev.Answer]:
    """Every answer to every question in *batches*, by question name."""
    reqs = build_requests(repo, batches)
    if not reqs:
        return {}
    s = session or jev.Session(output_dir, PHASE)
    results = s.ask_many(reqs)
    answers: dict[str, jev.Answer] = {}
    for r in results:
        for name, a in (r.answers or {}).items():
            answers[name] = a
    return answers


# ── 3.1 / 3.4 / 3.5 / 3.6 / 3.7 / 3.8: the triage-workflow request ──────────

#: ``triage_workflow._DASP_10`` labels plus its unknown label; a test holds the
#: two together.
DASP_LABELS: tuple[str, ...] = (
    "DASP-1: Reentrancy", "DASP-2: Access Control", "DASP-3: Arithmetic",
    "DASP-4: Unchecked Returns", "DASP-5: Denial of Service",
    "DASP-6: Bad Randomness", "DASP-7: Front-Running",
    "DASP-8: Time Manipulation", "DASP-9: Short Addresses",
    "DeFi-1: Flash Loan Manipulation", "DeFi-2: Oracle Manipulation",
    "DeFi-3: Governance Manipulation", "DeFi-4: Cross-Chain / L2",
    "DASP-10: Unknown",
)

#: The canonical severity ladder of ``standard_static_analyzers`` (#1030).
SEVERITY_LABELS: dict[str, str] = {
    "Critical": "direct loss or permanent lock of funds, or takeover, by any caller",
    "High": "loss of funds or a broken core invariant under realistic conditions",
    "Medium": "a conditional loss, a griefing vector, or a broken non-core property",
    "Low": "a minor issue with limited or unlikely impact",
    "Informational": "no security impact: style, gas, documentation or QA",
}


def severity_question(key: str) -> Choice:
    """Row 3.1: the finding's severity, from its description and code."""
    return Choice.of(
        f"Finding {key}: given what the code at its line does, how severe is the "
        f"defect the detector reports? Judge the code, not the tool's own label.",
        SEVERITY_LABELS)


def dasp_question(key: str) -> Choice:
    """Row 3.4: the finding's DASP category, from its description and code."""
    return Choice.of(
        f"Finding {key}: which vulnerability category does it report? Judge from "
        f"its description and the code, not from the detector's name alone.",
        list(DASP_LABELS))


def style_gas_question(key: str) -> Noul:
    """Row 3.7."""
    return Noul(
        f"Finding {key}: is it a style, gas or QA observation with no security "
        f"consequence?",
        true="style, gas or QA only",
        false="a possible security consequence")


def benign_question(key: str, rule: str) -> Noul:
    """Row 3.6: the dismissal question, naming the rule or path test that fired."""
    return Noul(
        f"Finding {key}: is it a known benign pattern, either test or mock code "
        f"or the documented safe form of this rule: {rule}? Answer no if the "
        f"code could still be the real defect.",
        true="a known benign pattern",
        false="could be the real defect")


def same_defect_question(a: str, b: str) -> Noul:
    """Row 3.5."""
    return Noul(
        f"Do findings {a} and {b} report the same defect at the same place in "
        f"the code, so that one is a duplicate of the other?",
        true="the same defect",
        false="different defects")


#: Hits further apart than this are never asked about as a pair. Wide enough to
#: span a correlation bucket's edge (#1051) and the ±3-line window (#1935).
PAIR_WINDOW = 10
#: Pairs asked per file at most, so a dense file cannot crowd out its request.
MAX_PAIRS_PER_FILE = 200


@dataclass
class TriageAnswers:  # mutable builder: filled once per triage run
    """What the triage workflow got back, keyed by finding index."""

    per: dict[int, dict[str, jev.Answer]] = field(default_factory=dict)
    pairs: dict[frozenset[int], jev.Answer] = field(default_factory=dict)

    def get(self, i: int, kind: str) -> jev.Answer | None:
        return self.per.get(i, {}).get(kind)

    def same(self, i: int, j: int) -> str | None:
        """``yes`` / ``no`` for a decided pair, ``None`` when undecided or not asked."""
        a = self.pairs.get(frozenset((i, j)))
        if a is None:
            return None
        st = jev.noul_state(a)
        return None if st == "unknown" else st


def candidate_pairs(findings: Sequence[Mapping]) -> list[tuple[int, int]]:
    """Index pairs of hits in one file within :data:`PAIR_WINDOW` lines. Pure."""
    by_file: dict[str, list[int]] = {}
    for i, f in enumerate(findings):
        by_file.setdefault(str(f.get("file", "") or ""), []).append(i)
    out: list[tuple[int, int]] = []
    for file, idx in by_file.items():
        if not file:
            continue
        idx = sorted(idx, key=lambda i: int(findings[i].get("line", 0) or 0))
        n = 0
        for a_pos, i in enumerate(idx):
            li = int(findings[i].get("line", 0) or 0)
            for j in idx[a_pos + 1:]:
                if int(findings[j].get("line", 0) or 0) - li > PAIR_WINDOW:
                    break
                if n >= MAX_PAIRS_PER_FILE:
                    break
                out.append((min(i, j), max(i, j)))
                n += 1
    return out


def ask_triage(
    repo: Path | str | None,
    findings: Sequence[Mapping],
    *,
    benign_rules: Mapping[int, str],
    output_dir: Path | str | None,
) -> TriageAnswers:
    """One request per file over the raw static-analysis hits. (3.1, 3.4-3.8)

    Each hit is asked its severity (3.1), DASP category (3.4), style/gas (3.7)
    and true-positive (3.8) questions; a hit a dismissal rule or the test-path
    test matched is also asked the benign-pattern question naming that rule
    (3.6); and every pair of hits within :data:`PAIR_WINDOW` lines the
    same-defect question (3.5). Asked before dedup, because the category and
    the pair answers are what dedup reads.
    """
    out = TriageAnswers()
    if not jev.enabled() or not findings:
        return out
    batches: dict[str, FileBatch] = {}
    names: dict[str, tuple[int, str]] = {}
    for i, f in enumerate(findings):
        file = str(f.get("file", "") or "")
        if not file:
            continue
        b = batches.setdefault(file, FileBatch(file))
        key = f"f{i}"
        line = int(f.get("line", 0) or 0)
        det = str(f.get("detector", "") or "")
        b.entries[key] = Entry(
            key=key, file=file, line=line, detector=det,
            tool=str(f.get("tool", "") or ""),
            severity=str(f.get("rawSeverity", "") or f.get("severity", "") or ""),
            description=str(f.get("description", "") or ""))
        ref = finding_ref(f)
        qs: dict[str, Question] = {
            jev_questions.TRUE_POSITIVE_KEY: jev_questions.true_positive_question(key, det, line),
            "styleGas": style_gas_question(key),
            "category": dasp_question(key),
            "severity": severity_question(key),
        }
        if i in benign_rules:
            qs["benign"] = benign_question(key, benign_rules[i])
        for kind, q in qs.items():
            name = f"{kind}_{key}"
            b.add(name, q, f"{TRIAGE}#{ref}.jev.{kind}", (key,))
            names[name] = (i, kind)
    for i, j in candidate_pairs(findings):
        file = str(findings[i].get("file", "") or "")
        name = f"sameDefect_f{i}_f{j}"
        batches[file].add(name, same_defect_question(f"f{i}", f"f{j}"),
                          f"{TRIAGE}#{finding_ref(findings[i])}.jev.sameDefect", (f"f{i}", f"f{j}"))
        names[name] = (-1, f"{i}:{j}")
    answers = ask_batches(repo, batches.values(), output_dir=output_dir)
    for name, a in answers.items():
        i, kind = names.get(name, (-2, ""))
        if i == -2:
            continue
        if i == -1:
            x, y = (int(v) for v in kind.split(":"))
            out.pairs[frozenset((x, y))] = a
        else:
            out.per.setdefault(i, {})[kind] = a
    return out


def choice_override(a: jev.Answer | None, heuristic: str) -> tuple[str, dict | None]:
    """``(value, record)``: the answer when it clears the bar, else *heuristic*.

    The record is written whenever there was an answer, so a reader sees the
    answer beside the heuristic even where the heuristic stood.
    """
    if a is None:
        return heuristic, None
    label = jev.choice_label(a)
    value = label if label != "unknown" else heuristic
    return value, a.record(heuristicValue=heuristic, applied=value != heuristic)


def combine_suspicious_confidence(heuristic: float, tp: jev.Answer | None,
                                  style: jev.Answer | None = None) -> float:
    """Row 3.9: the true-positive probability folded into the constant stack.

    ``(1 - TP_WEIGHT) * heuristic + TP_WEIGHT * p_tp``, then pulled down by a
    confident style/gas answer (3.7). Without a true-positive answer the
    heuristic value stands, byte for byte.
    """
    if tp is None:
        return heuristic
    v = (1 - TP_WEIGHT) * heuristic + TP_WEIGHT * tp.probability
    if style is not None and jev.noul_state(style) == "yes":
        v *= 1 - STYLE_DAMPING * style.probability
    return _clip(v)


# ── 3.3: is this finding about target code (reads 0.2) ────────────────────


def scope_answer(scope: Mapping | None, file: str) -> tuple[str, dict | None]:
    """``(state, record)`` of p0's per-file answer for *file*. (3.3, 3.6)

    p0 records the answer keyed by the repo-relative path; a finding may carry
    the same path or one with a leading ``./``.
    """
    rel = str(file or "").replace("\\", "/").lstrip("./") if file else ""
    for cand in (str(file or ""), rel):
        rec = jev_questions.in_scope_record(scope, cand)
        if rec is not None:
            return jev_questions.recorded_noul_state(rec), dict(rec)
    return "unknown", None


def is_directory_guess(reason: str) -> bool:
    """True when a drop reason is the directory-name guess, not the engagement's list."""
    r = str(reason or "")
    return bool(r) and not r.startswith("listed in scope.outOfScope") \
        and r != "not listed in scope.inScope"


#: The drop reason a confident "not target code" answer records. (3.3)
NOT_TARGET_REASON = "typed model: not audited target code (row 0.2)"


def _listed_in_scope(scope: Mapping | None, file: str) -> bool:
    from audit_core.sol_scope import path_matches_scope_entry, scope_path_needles

    rel = str(file or "").replace("\\", "/")
    return any(path_matches_scope_entry(n, rel)
               for n in scope_path_needles((scope or {}).get("inScope")))


def scope_drop(scope: Mapping | None, file: str, reason: str) -> tuple[str, dict | None]:
    """Row 3.3: the drop reason after p0's per-file answer, and its record.

    The engagement's own lists stay authoritative both ways: a file
    ``scope.outOfScope`` names stays dropped, and a file ``scope.inScope``
    names is never dropped on the answer. Between them, the answer replaces the
    directory-name guess: ``yes`` keeps a hit the guess would drop (the audited
    source under ``test/`` of #3514), ``no`` drops one the guess would keep
    (#3478). ``unknown`` leaves the guess standing. The guess is recorded as
    ``heuristicValue`` either way.
    """
    state, rec = scope_answer(scope, file)
    if rec is None:
        return reason, None
    new = reason
    if reason and is_directory_guess(reason) and state == "yes":
        new = ""
    elif not reason and state == "no" and not _listed_in_scope(scope, file):
        new = NOT_TARGET_REASON
    return new, {**rec, "heuristicValue": reason or "kept", "applied": new != reason}


# ── 3.2: custom-rule categories from the protocol-category Nouls (1.2) ──────

#: Which custom rule categories (``custom_pattern_matching.CATEGORY_TRIGGERS``)
#: each p1 protocol-category bucket (row 1.2) makes worth running. A test holds
#: the keys to ``jev_questions.PROTOCOL_CATEGORIES`` and the values to the
#: trigger table.
BUCKET_RULE_CATEGORIES: dict[str, tuple[str, ...]] = {
    "vault-erc4626": ("erc4626", "defi-math", "accumulation"),
    "lending-cdp": ("oracle", "defi-math", "accounting", "flash-loan"),
    "amm-dex": ("defi-math", "mev-ordering", "accounting", "flash-loan"),
    "staking-rewards": ("defi-math", "accumulation", "accounting"),
    "bridge-messaging": ("bridge", "cross-chain"),
    "governance-timelock": ("emergency", "access-control"),
    "oracle-adapter": ("oracle",),
    "account-abstraction": ("signature",),
    "hooks-plugins": ("read-only-reentrancy", "mev-ordering"),
    "upgradeable-modular": ("evm-edge", "access-control"),
}


def category_evidence(output_dir: Path | str | None) -> dict[str, dict]:
    """``bucket -> {probability, decisionId}`` from p1's recorded row 1.2 answers.

    Read from ``jev-decisions.json`` by the question text, the way row 2.8
    reads them, so this step asks nothing and carries p1's decision ids.
    """
    texts = {q.instructions: b for b, q in jev_questions.PROTOCOL_CATEGORY.items()}
    out: dict[str, dict] = {}
    for r in jev.load_decisions(output_dir).get("decisions") or []:
        if not isinstance(r, dict) or r.get("primitive") != "noul":
            continue
        bucket = texts.get(str(r.get("question") or ""))
        if bucket is None:
            continue
        try:
            p = float(r.get("probability") or 0.0)
        except (TypeError, ValueError):
            continue
        cur = out.get(bucket)
        if cur is None or p > cur["probability"]:
            out[bucket] = {"probability": round(p, 4), "decisionId": str(r.get("id") or "")}
    return out


def arbitrate_rule_categories(
    activated: list[dict], evidence: Mapping[str, dict], *, category_only: set[str],
) -> tuple[list[dict], dict[str, dict]]:
    """Row 3.2: the categories to run, and a record for each one the answers touched.

    A category is added when a bucket that maps to it answered ``yes``. One the
    token intersection activated is dropped only when its tokens all came from
    the fingerprint's category (``category_only``) and every bucket that maps
    to it answered ``no``: a dependency or ERC token is evidence the answer
    does not speak to. The intersection verdict is kept as ``heuristicValue``.
    Pure.
    """
    by_cat: dict[str, list[tuple[str, dict]]] = {}
    for bucket, cats in BUCKET_RULE_CATEGORIES.items():
        for cat in cats:
            by_cat.setdefault(cat, []).append((bucket, dict(evidence.get(bucket) or {})))
    active = {a["category"]: a for a in activated}
    records: dict[str, dict] = {}
    for cat, rows in sorted(by_cat.items()):
        answered = [(b, e) for b, e in rows if e.get("decisionId")]
        if not answered:
            continue
        best_b, best = max(answered, key=lambda be: be[1]["probability"])
        p = best["probability"]
        heuristic = cat in active
        now = heuristic
        if p >= jev.NOUL_YES and not heuristic:
            now = True
            active[cat] = {"category": cat,
                           "reason": f"typed model: protocol category {best_b} (p={p:.2f})"}
        elif (heuristic and cat in category_only and len(answered) == len(rows)
              and p <= jev.NOUL_NO):
            now = False
            active.pop(cat, None)
        records[cat] = {"decisionId": best["decisionId"], "probability": p,
                        "bucket": best_b, "heuristicValue": heuristic, "active": now}
    ordered = [active[c] for c in sorted(active)]
    return ordered, records


# ── 3.19: llmReasoning ─────────────────────────────────────────────────────


def stamp_row(row: Any, answers: Mapping[str, jev.Answer | None],
              records: Mapping[str, dict | None]) -> None:
    """Write the true-positive record, every other record, and llmReasoning.

    *answers* holds the live answers (for the 3.19 line); *records* the
    records to write under ``jev``, each already carrying its heuristicValue.
    """
    block = dict(getattr(row, "jev", {}) or {})
    for k, rec in records.items():
        if rec:
            block[k] = rec
    tp = answers.get(jev_questions.TRUE_POSITIVE_KEY)
    if tp is not None:
        block.setdefault(jev_questions.TRUE_POSITIVE_KEY, tp.record())
        row.llmReasoning = jev_questions.with_llm_reasoning(
            row.llmReasoning, jev_questions.llm_reasoning_line(tp))
    if block:
        row.jev = block


# ── shared readers for later p3 steps ──────────────────────────────────────


def tp_probability(row: Any) -> float | None:
    rec = jev_questions.true_positive_record(row)
    if rec is None:
        return None
    try:
        return float(rec.get("probability"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def style_gas_state(row: Any) -> str:
    """The recorded 3.7 answer on a triage row: ``yes`` / ``no`` / ``unknown``."""
    block = getattr(row, "jev", None) if not isinstance(row, Mapping) else row.get("jev")
    rec = (block or {}).get("styleGas") if isinstance(block, Mapping) else None
    return jev_questions.recorded_noul_state(rec)


def descriptions(output_dir: Path | str | None) -> dict[tuple[str, str, int], str]:
    """``(detector, file, line) -> description`` from the run's static-analysis.json.

    The triage rows do not carry the description (the gap #1850 names); the
    states of 3.10, 3.12 and 3.13 need it, so it is read back from the artifact
    the rows were triaged from. Never raises.
    """
    data = sibling(output_dir, SA)
    out: dict[tuple[str, str, int], str] = {}
    for run in (data.get("runs") or []) if isinstance(data, dict) else []:
        for f in (run.get("findings") or []) if isinstance(run, dict) else []:
            if isinstance(f, dict):
                try:
                    line = int(f.get("line", 0) or 0)
                except (TypeError, ValueError):
                    line = 0
                out.setdefault((str(f.get("detector", "")), str(f.get("file", "")), line),
                               str(f.get("description", "") or ""))
    return out


def sibling(output_dir: Path | str | None, rel: str) -> dict:
    """An artifact under the run root (``p3_automated_triage/x.json``), or ``{}``."""
    import json

    root = jev.audit_root(output_dir)
    if root is None:
        return {}
    try:
        data = json.loads((root / rel).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def row_batches(
    rows: Iterable[Any], *, desc: Mapping[tuple[str, str, int], str] | None = None,
    prefix: str = "r",
) -> tuple[dict[str, FileBatch], dict[int, str]]:
    """One :class:`FileBatch` per file for triage *rows*; ``(batches, row index -> key)``."""
    batches: dict[str, FileBatch] = {}
    keys: dict[int, str] = {}
    for i, r in enumerate(rows):
        file = str(getattr(r, "file", "") or "")
        if not file:
            continue
        line = int(getattr(r, "line", 0) or 0)
        det = str(getattr(r, "detector", "") or "")
        key = f"{prefix}{i}"
        text = (desc or {}).get((det, file, line), "") or jev_questions.strip_llm_reasoning(
            str(getattr(r, "reason", "") or ""))
        batches.setdefault(file, FileBatch(file)).entries[key] = Entry(
            key=key, file=file, line=line, detector=det,
            tool=str(getattr(r, "tool", "") or ""),
            severity=str(getattr(r, "severity", "") or ""), description=text)
        keys[i] = key
    return batches, keys


# ── 3.10 / 3.11: does this finding threaten threat-model item X ─────────────

#: The ``CrossRefResult`` fields a threat pairing can fill, with the noun the
#: question uses for each.
THREAT_KINDS: dict[str, str] = {
    "risk_cluster": "risk cluster",
    "hypothesis_match": "threat hypothesis",
    "invariant_match": "protocol invariant",
    "attack_tree_match": "attack-tree leaf",
    "privilege_matrix_match": "privileged power",
}

#: A kind with at most this many items has every item asked about; above it,
#: only the item the token matcher picked. Small threat models get pairings the
#: matcher missed; a large one is not flooded with pairs.
ASK_ALL_BELOW = 6


@dataclass(frozen=True, slots=True)
class ThreatItem:
    key: str
    kind: str
    text: str
    #: What the ``CrossRefResult`` field holds when this item matches: the
    #: same string the token matcher returns for it.
    value: str


def threat_items(
    risk_clusters: Sequence[Mapping], hypotheses: Sequence[Mapping], invariants: Mapping,
    attack_trees: Sequence[Mapping], privilege_matrix: Sequence[Mapping],
) -> list[ThreatItem]:
    """Every threat-model item a finding can be paired with. Pure."""
    from audit_core.phases.p3_automated_triage.cross_referencing import _collect_leaves

    items: list[ThreatItem] = []
    for i, rc in enumerate(risk_clusters or []):
        name = str(rc.get("name") or "")
        if name:
            risks = "; ".join(str(r) for r in rc.get("risks") or [])
            items.append(ThreatItem(f"rc{i}", "risk_cluster",
                                    f"{name}: {rc.get('description') or ''} {risks}".strip(), name))
    for i, h in enumerate(hypotheses or []):
        desc = str(h.get("description") or h.get("hypothesis") or "")
        if desc:
            items.append(ThreatItem(f"hy{i}", "hypothesis_match", desc, desc))
    n = 0
    for cat in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in (invariants or {}).get(cat) or []:
            desc = str((inv or {}).get("description") or "")
            if desc:
                items.append(ThreatItem(f"inv{n}", "invariant_match", desc, desc))
                n += 1
    n = 0
    for tree in attack_trees or []:
        tree_id = tree.get("id", tree.get("protocolType", ""))
        for leaf in _collect_leaves(tree.get("root", {})):
            goal = str(leaf.get("goal") or "")
            if goal:
                items.append(ThreatItem(f"leaf{n}", "attack_tree_match",
                                        f"{goal}. {leaf.get('description') or ''}".strip(),
                                        f"{goal} [tree:{tree_id}]"))
                n += 1
    for i, e in enumerate(privilege_matrix or []):
        func = str(e.get("function") or "")
        if not func:
            continue
        flags = [k for k in ("canSteal", "canFreeze", "canBrick") if e.get(k)]
        impact = ", ".join(flags) if flags else "privileged"
        items.append(ThreatItem(f"priv{i}", "privilege_matrix_match",
                                f"{func} held by {e.get('actor', '')} ({impact})",
                                f"affects privileged function '{func}' "
                                f"(actor={e.get('actor', '')}, {impact})"))
    return items


def threat_question(row_key: str, item: ThreatItem) -> Noul:
    """Row 3.10."""
    return Noul(
        f"Does finding {row_key} threaten {item.key}, the "
        f"{THREAT_KINDS[item.kind]} listed under threatItems: would the defect "
        f"the finding reports, if it is real, break or realise that item?",
        true="the finding threatens this item",
        false="the finding is unrelated to this item")


def ask_threat_pairs(
    repo: Path | str | None, rows: Sequence[Any], heuristic: Sequence[Mapping[str, str]],
    items: Sequence[ThreatItem], *, output_dir: Path | str | None,
    desc: Mapping[tuple[str, str, int], str] | None = None,
) -> dict[int, dict[str, jev.Answer]]:
    """``row index -> {item key: answer}`` for the candidate pairs of every row.

    One request per file holds every pair of that file's rows. A row's
    candidates per kind are the item its token matcher picked plus, for a kind
    with at most :data:`ASK_ALL_BELOW` items, every item of that kind.
    """
    if not jev.enabled() or not items or not rows:
        return {}
    by_kind: dict[str, list[ThreatItem]] = {}
    for it in items:
        by_kind.setdefault(it.kind, []).append(it)
    batches, keys = row_batches(rows, desc=desc)
    names: dict[str, tuple[int, str]] = {}
    for i, r in enumerate(rows):
        key = keys.get(i)
        if key is None:
            continue
        b = batches[str(getattr(r, "file", ""))]
        picked: list[ThreatItem] = []
        for kind, kind_items in by_kind.items():
            hv = (heuristic[i] or {}).get(kind, "")
            cands = list(kind_items) if len(kind_items) <= ASK_ALL_BELOW else \
                [it for it in kind_items if hv and it.value == hv][:1]
            picked.extend(cands)
        for it in picked:
            name = f"threat_{key}_{it.key}"
            b.extra.setdefault("threatItems", {})[it.key] = it.text
            b.add(name, threat_question(key, it),
                  f"{TRIAGE}#{finding_ref(r)}.jev.threat.{it.kind}", (key,))
            names[name] = (i, it.key)
    answers = ask_batches(repo, batches.values(), output_dir=output_dir)
    out: dict[int, dict[str, jev.Answer]] = {}
    for name, a in answers.items():
        if name in names:
            i, ik = names[name]
            out.setdefault(i, {})[ik] = a
    return out


def apply_threat_answers(xref: Any, answers: Mapping[str, jev.Answer],
                         items: Mapping[str, ThreatItem]) -> dict[str, dict]:
    """Row 3.10 on one ``CrossRefResult``: fill or clear each matcher field.

    A ``yes`` fills the field with the most probable item; with no ``yes``, a
    ``no`` about the item the matcher picked clears it; anything else leaves
    the matcher's value. Returns the record per kind, with the matcher value as
    ``heuristicValue``.
    """
    records: dict[str, dict] = {}
    for kind in THREAT_KINDS:
        answered = [(items[k], a) for k, a in answers.items() if k in items and items[k].kind == kind]
        if not answered:
            continue
        heuristic = getattr(xref, kind)
        yes = [(it, a) for it, a in answered if jev.noul_state(a) == "yes"]
        if yes:
            it, a = max(yes, key=lambda ia: ia[1].probability)
            value = it.value
        else:
            mine = [(it, a) for it, a in answered if heuristic and it.value == heuristic]
            if mine and jev.noul_state(mine[0][1]) == "no":
                it, a = mine[0]
                value = ""
            else:
                it, a = max(answered, key=lambda ia: ia[1].probability)
                value = heuristic
        setattr(xref, kind, value)
        records[kind] = a.record(item=it.key, heuristicValue=heuristic, applied=value != heuristic)
    return records


def provenance_line(kind: str, a: jev.Answer) -> str:
    """The ``llmReasoning`` line for a non-true-positive decision (3.12, 3.13)."""
    return f"jev:{a.decisionId} {kind} p={a.probability:.4f} model={a.modelVersion}"


# ── 3.12: context FP with the body in state ────────────────────────────────

#: Row 3.12's reentrancy question; the access half is row 1.8's
#: ``jev_questions.UNPRIVILEGED_REACH``, asked with the same wording.
LOCK_COVERS = Noul(
    "Is every external call this function makes covered by a reentrancy lock: "
    "the transient or storage lock described under reentrancyLockScope, applied "
    "to this function and to every function that shares the state it updates "
    "after the call?",
    true="the call is covered by the lock",
    false="the call is not covered, or the lock does not reach the shared state",
)

ACCESS_FP_REASON = (
    "Access control finding on a guarded function: the typed model reads the "
    "state write as reachable only by a privileged caller (row 1.8)")
LOCK_FP_REASON = (
    "Reentrancy finding on a call the declared reentrancy lock covers "
    "(reentrancyLockScope, read by the typed model)")


def context_class(detector: str) -> str:
    """``access`` / ``reentrancy`` / ``""``: which 3.12 question a detector gets."""
    from audit_core.phases.p3_automated_triage.fp_classification import (
        _is_access_control_detector,
    )

    d = str(detector or "").lower()
    if "reentran" in d:
        return "reentrancy"
    if _is_access_control_detector(d):
        return "access"
    return ""


def ask_context_fp(
    repo: Path | str | None, rows: Sequence[Any], *, lock_scope: Mapping | None,
    output_dir: Path | str | None, desc: Mapping[tuple[str, str, int], str] | None = None,
) -> dict[int, jev.Answer]:
    """``row index -> answer`` for every access or reentrancy row. (3.12)

    The state is the flagged function with its contract's skeleton (the shape
    row 1.8 asks about), the snippet's finding, and for a reentrancy row the
    ``reentrancyLockScope`` rows static analysis recorded and nothing read.
    """
    from audit_core import jev_state

    if not jev.enabled() or repo is None:
        return {}
    reqs: list[tuple[dict, dict, str]] = []
    idx: list[int] = []
    for i, r in enumerate(rows):
        cls = context_class(getattr(r, "detector", ""))
        line = int(getattr(r, "line", 0) or 0)
        file = str(getattr(r, "file", "") or "")
        if not cls or line <= 0 or _resolve(repo, file) is None:
            continue
        finding = {"detector": r.detector, "line": line,
                   "description": (desc or {}).get((r.detector, file, line), "")}
        ctx: dict[str, Any] = {"finding": finding}
        if cls == "reentrancy":
            ctx["reentrancyLockScope"] = dict(lock_scope or {})
        state = jev_state.function_state(repo, file, line, context=ctx)
        if "skippedReason" in state:
            continue
        q = jev_questions.UNPRIVILEGED_REACH if cls == "access" else LOCK_COVERS
        reqs.append((state, {cls: q}, f"{TRIAGE}#{finding_ref(r)}.jev.contextFp"))
        idx.append(i)
    if not reqs:
        return {}
    results = jev.Session(output_dir, PHASE).ask_many(reqs)
    out: dict[int, jev.Answer] = {}
    for i, res in zip(idx, results, strict=True):
        for a in (res.answers or {}).values():
            out[i] = a
    return out


def apply_context_fp(detector: str, heuristic: str | None,
                     a: jev.Answer | None) -> tuple[str | None, dict | None]:
    """Row 3.12's verdict for one row, and its record. Pure.

    For an access row the answer is "can an unprivileged caller reach the
    write?": ``no`` is a false positive, ``yes`` is not. For a reentrancy row
    it is "is the call covered by the lock?": ``yes`` is a false positive.
    ``unknown`` keeps the keyword verdict. A keyword verdict from a rule of a
    different class (an upgrade rule on an access detector) is not the
    answer's to overturn.
    """
    if a is None:
        return heuristic, None
    cls = context_class(detector)
    st = jev.noul_state(a)
    fp = (st == "no") if cls == "access" else (st == "yes")
    not_fp = (st == "yes") if cls == "access" else (st == "no")
    own = bool(heuristic) and str(heuristic).startswith(
        ("Access control finding", "Reentrancy finding"))
    if fp:
        verdict: str | None = ACCESS_FP_REASON if cls == "access" else LOCK_FP_REASON
    elif not_fp:
        verdict = None if (own or not heuristic) else heuristic
    else:
        verdict = heuristic
    return verdict, a.record(heuristicValue=heuristic or "", applied=verdict != heuristic)


# ── 3.13: is this behaviour accepted by spec statement X ───────────────────

#: Spec statements asked about per finding at most; above it, the ones sharing
#: the most words with the finding.
MAX_SPEC_STATEMENTS = 20


def spec_statements(trace_specs: Sequence[Mapping], flow_specs: Sequence[Mapping]) -> list[tuple[str, str]]:
    """``[(id, text)]`` for every documented risk, edge case and precondition."""
    out: list[tuple[str, str]] = []
    for ts in trace_specs or []:
        for risk in ts.get("risks") or []:
            if risk:
                out.append((f"sp{len(out)}", f"{ts.get('flow', '')}: accepted risk: {risk}"))
    for fs in flow_specs or []:
        for key, label in (("edgeCases", "edge case"), ("preconditions", "precondition")):
            for text in fs.get(key) or []:
                if text:
                    out.append((f"sp{len(out)}", f"{fs.get('flow', '')}: {label}: {text}"))
    return out


def _overlap(a: str, b: str) -> int:
    ta = {t for t in re.findall(r"\w+", a.lower()) if len(t) > 4}
    return sum(1 for t in re.findall(r"\w+", b.lower()) if len(t) > 4 and t in ta)


def spec_question(key: str, sid: str) -> Noul:
    """Row 3.13."""
    return Noul(
        f"Is the behaviour finding {key} reports explicitly accepted by spec "
        f"statement {sid} (listed under specStatements), so that it is intended "
        f"rather than a defect? Answer no if the statement only mentions the "
        f"same words.",
        true="explicitly accepted by the spec",
        false="not accepted by this statement")


def ask_flow_spec(
    repo: Path | str | None, rows: Sequence[Any], statements: Sequence[tuple[str, str]], *,
    output_dir: Path | str | None, desc: Mapping[tuple[str, str, int], str] | None = None,
) -> dict[int, dict[str, jev.Answer]]:
    """``row index -> {statement id: answer}``; all pairs of a file in one request."""
    if not jev.enabled() or not statements or not rows:
        return {}
    texts = dict(statements)
    batches, keys = row_batches(rows, desc=desc)
    names: dict[str, tuple[int, str]] = {}
    for i, r in enumerate(rows):
        key = keys.get(i)
        if key is None:
            continue
        entry = batches[r.file].entries[key]
        ranked = sorted(statements, key=lambda st: -_overlap(f"{r.detector} {entry.description}", st[1]))
        b = batches[r.file]
        for sid, _text in ranked[:MAX_SPEC_STATEMENTS]:
            b.extra.setdefault("specStatements", {})[sid] = texts[sid]
            name = f"spec_{key}_{sid}"
            b.add(name, spec_question(key, sid), f"{TRIAGE}#{finding_ref(r)}.jev.flowSpec", (key,))
            names[name] = (i, sid)
    answers = ask_batches(repo, batches.values(), output_dir=output_dir)
    out: dict[int, dict[str, jev.Answer]] = {}
    for name, a in answers.items():
        if name in names:
            i, sid = names[name]
            out.setdefault(i, {})[sid] = a
    return out


def apply_flow_spec(heuristic: str | None, answers: Mapping[str, jev.Answer],
                    statements: Mapping[str, str]) -> tuple[str | None, dict | None, jev.Answer | None]:
    """Row 3.13's verdict, its record, and the deciding answer. Pure.

    A ``yes`` for any statement is a false positive; every statement answered
    ``no`` clears the token verdict (#1850's overflow); otherwise it stands.
    """
    if not answers:
        return heuristic, None, None
    yes = [(sid, a) for sid, a in answers.items() if jev.noul_state(a) == "yes"]
    if yes:
        sid, a = max(yes, key=lambda sa: sa[1].probability)
        verdict: str | None = (f"Finding describes behaviour spec statement {sid} "
                               f"accepts (typed model): {statements.get(sid, '')[:80]}")
    else:
        sid, a = max(answers.items(), key=lambda sa: sa[1].probability)
        all_no = all(jev.noul_state(x) == "no" for x in answers.values())
        verdict = None if all_no else heuristic
    return verdict, a.record(statement=sid, heuristicValue=heuristic or "",
                             applied=verdict != heuristic), a


# ── 3.16: the synthesis queue, threatened invariants, leaf coverage ────────

#: Pairs asked per kind per lead at most. Above it only the pairs the token
#: test matched are asked, so the answer can veto them but adds none.
MAX_SYNTH_ITEMS = 30


@dataclass
class SynthAnswers:  # mutable builder: one synthesis run's answers
    """Row 3.16's answers: the queue Scores and the two pairings."""

    #: entryPoint -> Score answer
    queue: dict[str, jev.Answer] = field(default_factory=dict)
    #: (invariant position, confirmed-lead index) -> Noul answer
    invariants: dict[tuple[int, int], jev.Answer] = field(default_factory=dict)
    #: (tree position, leaf goal, confirmed-lead index) -> Noul answer
    leaves: dict[tuple[int, str, int], jev.Answer] = field(default_factory=dict)


def all_invariants(invariants: Mapping) -> list[dict]:
    """``find_invariants_threatened_by_triage``'s iteration order, in one list."""
    out: list[dict] = []
    for bucket in ("accounting", "authorization", "lifecycle", "economic"):
        out.extend(x for x in (invariants or {}).get(bucket) or [] if isinstance(x, dict))
    return out


def tree_leaves(threat_model: Mapping) -> list[tuple[int, str]]:
    """``(tree position, leaf goal)`` in ``score_attack_tree_leaf_coverage``'s order."""
    out: list[tuple[int, str]] = []

    def walk(node: Mapping) -> list[str]:
        kids = node.get("children", [])
        if not kids:
            g = node.get("goal", "")
            return [g] if g else []
        return [g for k in kids for g in walk(k)]

    for t, tree in enumerate(threat_model.get("attackTrees") or []):
        for goal in walk(tree.get("root", tree)):
            out.append((t, goal))
    return out


def queue_question() -> Score:
    """Row 3.16's Score, on row 2.17's locus-risk rubric."""
    return Score(
        "Given this entry point's code and the static-analysis leads in its "
        "file (each with its true-positive probability), how urgent is a manual "
        "review of it?", jev_questions.LOCUS_RISK_LEVELS)


def ask_synthesis(
    repo: Path | str | None, threat_model: Mapping, invariants: Mapping, triage: Mapping,
    *, heuristic_inv: Iterable[tuple[int, int]] = (), heuristic_leaf: Iterable[tuple[int, str, int]] = (),
    output_dir: Path | str | None,
) -> SynthAnswers:
    """Ask row 3.16's three kinds of question. Off returns an empty result."""
    from types import SimpleNamespace

    out = SynthAnswers()
    if not jev.enabled() or repo is None:
        return out
    leads = [x for x in triage.get("confirmedLeads") or [] if isinstance(x, dict)]
    s = jev.Session(output_dir, PHASE)

    # Score per queue entry: its code, and the leads in its file.
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        _basename_stem,
        _entry_point_stem,
    )

    reqs: list[tuple[dict, dict, str]] = []
    eps: list[str] = []
    for entry in threat_model.get("reviewQueue") or []:
        ep = str((entry or {}).get("entryPoint") or "")
        if not ep:
            continue
        stem = _entry_point_stem(ep)
        mine = [{"detector": x.get("detector", ""), "file": x.get("file", ""),
                 "line": x.get("line", 0), "truePositive": tp_probability(x)}
                for x in leads if _basename_stem(str(x.get("file") or "")) == stem]
        state = jev_questions.code_state(repo, ep, context={
            "entry": {"entryPoint": ep, "accessControl": entry.get("accessControl", ""),
                      "basePriority": entry.get("priority", 0)},
            "leads": mine})
        if "skippedReason" in state:
            continue
        reqs.append((state, {"reviewUrgency": queue_question()},
                     f"p3_automated_triage/phase3-synthesis.json#reviewPriorityQueue[{ep}]"))
        eps.append(ep)
    for ep, res in zip(eps, s.ask_many(reqs), strict=True):
        a = res.get("reviewUrgency")
        if a is not None:
            out.queue[ep] = a

    # Nouls per (invariant, lead) and (leaf, lead), every pair of a file in one request.
    invs = all_invariants(invariants)
    leaves = tree_leaves(threat_model)
    inv_h = {(i, j) for i, j in heuristic_inv}
    leaf_h = {(t, g, j) for t, g, j in heuristic_leaf}
    rows = [SimpleNamespace(**{k: x.get(k, "") for k in ("detector", "file", "line", "reason",
                                                        "tool", "severity")}) for x in leads]
    batches, keys = row_batches(rows, desc=descriptions(output_dir))
    names: dict[str, tuple] = {}
    for j, r in enumerate(rows):
        key = keys.get(j)
        if key is None:
            continue
        b = batches[r.file]
        inv_idx = range(len(invs)) if len(invs) <= MAX_SYNTH_ITEMS else \
            [i for i in range(len(invs)) if (i, j) in inv_h]
        for i in inv_idx:
            ik = f"inv{i}"
            b.extra.setdefault("invariants", {})[ik] = str(invs[i].get("description") or "")
            name = f"invariant_{key}_{ik}"
            b.add(name, Noul(
                f"Does finding {key} evidence a threat to invariant {ik} (listed under "
                f"invariants): if the finding is real, can the invariant be broken?"),
                f"p3_automated_triage/phase3-synthesis.json#threatenedInvariants[{ik}]", (key,))
            names[name] = ("inv", i, j)
        leaf_idx = range(len(leaves)) if len(leaves) <= MAX_SYNTH_ITEMS else \
            [n for n, (t, g) in enumerate(leaves) if (t, g, j) in leaf_h]
        for n in leaf_idx:
            t, goal = leaves[n]
            lk = f"leaf{n}"
            b.extra.setdefault("attackTreeLeaves", {})[lk] = goal
            name = f"leaf_{key}_{lk}"
            b.add(name, Noul(
                f"Does finding {key} cover attack-tree leaf {lk} (listed under "
                f"attackTreeLeaves): is it evidence that this attack step is possible here?"),
                f"p3_automated_triage/phase3-synthesis.json#attackTreeCoverage[{lk}]", (key,))
            names[name] = ("leaf", t, goal, j)
    for name, a in ask_batches(repo, batches.values(), output_dir=output_dir, session=s).items():
        tag = names.get(name)
        if tag is None:
            continue
        if tag[0] == "inv":
            out.invariants[(tag[1], tag[2])] = a
        else:
            out.leaves[(tag[1], tag[2], tag[3])] = a
    return out


# ── 3.17: coverage blind-spot priority from the uncovered body ─────────────

#: The rubric for an untested function, lowest first. Levels 3 and up rank a
#: blind spot ``critical``.
BLIND_SPOT_LEVELS: tuple[str, ...] = (
    "none: a view, pure helper or event; controls nothing",
    "low: writes state that holds no value and grants no privilege",
    "moderate: updates accounting, configuration or a parameter",
    "high: moves value or changes a privileged setting",
    "critical: moves value or grants privilege, reachable by any caller",
)
_CRITICAL_LEVEL = 3
#: Uncovered functions scored per file at most.
MAX_BLIND_SPOT_FUNCTIONS = 12


def blind_spot_question(name: str) -> Score:
    """Row 3.17."""
    return Score(f"The function {name} has no test coverage. How much value or "
                 f"privilege does its body control?", BLIND_SPOT_LEVELS)


def _same_file(a: str, b: str) -> bool:
    a, b = str(a).replace("\\", "/"), str(b).replace("\\", "/")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def score_blind_spots(
    repo: Path | str | None, targets: list[dict], zero_functions: Sequence[Mapping], *,
    output_dir: Path | str | None,
) -> list[dict]:
    """Row 3.17: re-rank coverage review targets from their uncovered bodies.

    One request per target file holds a Score per uncovered function (the
    LCOV zero-hit functions in that file, or every function the file declares
    when the whole file is uncovered). A confident answer at level 3 or above
    makes the target ``critical``, below it ``high``; the filename-substring
    value is kept as ``heuristicValue``, and the list is re-sorted, critical
    first and then by the strongest Score, stable otherwise. (#3839)
    """
    from audit_core import jev_state

    if not jev.enabled() or repo is None or not targets:
        return targets
    reqs: list[tuple[dict, dict, dict]] = []
    owners: list[tuple[int, dict[str, str]]] = []
    for t_i, t in enumerate(targets):
        file = str(t.get("file") or "")
        path = _resolve(repo, file)
        if path is None:
            continue
        names = [str(f.get("function") or "") for f in zero_functions
                 if _same_file(str(f.get("file") or ""), file) and f.get("function")]
        if not names:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            names = re.findall(r"\bfunction\s+(\w+)\s*\(", text)
        names = list(dict.fromkeys(names))[:MAX_BLIND_SPOT_FUNCTIONS]
        functions: dict[str, str] = {}
        context = ""
        for n in names:
            st = jev_state.function_state(repo, file, n)
            if "function" in st:
                functions[n] = st["function"]
                context = context or st.get("contract_context", "")
        if not functions:
            continue
        qmap = {f"value_{k}": n for k, n in enumerate(functions)}
        state = {"file": file, "functions": functions}
        if context:
            state["contract_context"] = context
        qs = {q: blind_spot_question(n) for q, n in qmap.items()}
        cons = {q: f"p3_automated_triage/coverage-analysis.json#reviewTargets[{file}].{n}"
                for q, n in qmap.items()}
        reqs.append((state, qs, cons))
        owners.append((t_i, qmap))
    if not reqs:
        return targets
    results = jev.Session(output_dir, PHASE).ask_many(reqs)
    strength: dict[int, float] = {}
    out = [dict(t) for t in targets]
    for (t_i, qmap), res in zip(owners, results, strict=True):
        confident = [(q, a) for q, a in (res.answers or {}).items()
                     if a.confidence >= jev.CHOICE_MIN_CONFIDENCE]
        if not confident:
            continue
        q, a = max(confident, key=lambda qa: qa[1].value)
        heuristic = out[t_i].get("priority", "")
        out[t_i]["priority"] = "critical" if a.level >= _CRITICAL_LEVEL else "high"
        out[t_i]["jev"] = {"priority": a.record(function=qmap[q], heuristicValue=heuristic,
                                                applied=out[t_i]["priority"] != heuristic)}
        strength[t_i] = float(a.value)
    order = sorted(range(len(out)), key=lambda i: (
        0 if out[i].get("priority") == "critical" else 1, -strength.get(i, -1.0)))
    return [out[i] for i in order]


# ── 3.18: does this target exhibit the precondition of exploit E ───────────

EXPLOIT_STRENGTH_LEVELS: tuple[str, ...] = (
    "weak: the target shares names or primitives with the exploit, nothing more",
    "partial: some of the exploited preconditions hold in this code",
    "strong: the precondition the exploit used holds in this code",
)
_STRENGTH_CONFIDENCE = ("low", "medium", "high")


def ask_known_exploits(
    repo: Path | str | None, matches: Sequence[Any], exploits: Mapping[str, Mapping],
    triage: Mapping, *, output_dir: Path | str | None,
) -> dict[str, jev.Answer]:
    """Row 3.18: every matched exploit's precondition and strength, one request.

    The state is the matched exploits (name, bug class, the patterns that hit),
    the bodies of the functions the confirmed leads sit in, and the run's p1
    skeleton when it fits. Returns answers by question name.
    """
    from audit_core import jev_state

    if not jev.enabled() or repo is None or not matches:
        return {}
    functions: dict[str, str] = {}
    for lead in (triage or {}).get("confirmedLeads") or []:
        if len(functions) >= 12 or not isinstance(lead, dict):
            break
        file, line = str(lead.get("file") or ""), int(lead.get("line") or 0)
        if line <= 0 or _resolve(repo, file) is None:
            continue
        st = jev_state.function_state(repo, file, line)
        if "function" in st:
            functions.setdefault(f"{st.get('contract', '')}.{st.get('name', '')}", st["function"])
    state: dict[str, Any] = {"exploits": {}, "functions": functions}
    skel = jev_questions.run_skeleton(output_dir)
    if skel:
        state["skeleton"] = skel
    qs: dict[str, Question] = {}
    cons: dict[str, str] = {}
    for m in matches:
        ex = exploits.get(m.exploitName, {})
        state["exploits"][m.matchId] = {
            "name": m.exploitName, "protocol": m.protocol, "bugClass": m.bugClass,
            "patternsMatched": m.pattern, "reference": ex.get("reference", "")}
        qs[f"precondition_{m.matchId}"] = Noul(
            f"Does this target exhibit the precondition of exploit {m.matchId} "
            f"({m.exploitName}, {m.bugClass}) listed under exploits: the code shape "
            f"that made that exploit possible, not merely the same names?",
            true="the precondition holds here", false="only the names overlap")
        qs[f"strength_{m.matchId}"] = Score(
            f"How strongly does this target match exploit {m.matchId}?",
            EXPLOIT_STRENGTH_LEVELS)
        for k in ("precondition", "strength"):
            cons[f"{k}_{m.matchId}"] = (
                f"p3_automated_triage/known-exploit-matches.json#matches[{m.matchId}].jev.{k}")
    res = jev.Session(output_dir, PHASE).ask(state, qs, cons)
    return dict(res.answers or {})


def apply_known_exploit(m: Any, answers: Mapping[str, jev.Answer]) -> None:
    """Row 3.18 on one match: ``no`` is ``low``; ``yes`` takes the strength.

    A ``yes`` whose strength Score is under the confidence bar reads as
    ``medium``. ``unknown`` keeps the hit-count confidence. The hit-count
    value is kept as ``heuristicValue``.
    """
    pre = answers.get(f"precondition_{m.matchId}")
    strength = answers.get(f"strength_{m.matchId}")
    if pre is None:
        return
    heuristic = m.confidence
    st = jev.noul_state(pre)
    if st == "no":
        value = "low"
    elif st == "yes":
        if strength is not None and strength.confidence >= jev.CHOICE_MIN_CONFIDENCE:
            value = _STRENGTH_CONFIDENCE[max(0, min(2, strength.level))]
        else:
            value = "medium"
    else:
        value = heuristic
    m.confidence = value
    block = {"precondition": pre.record(heuristicValue=heuristic, applied=value != heuristic)}
    if strength is not None:
        block["strength"] = strength.record()
    m.jev = block


def pair_verdict(heuristic: bool, a: jev.Answer | None) -> bool:
    """A decided answer replaces the token test; ``unknown`` or none keeps it."""
    st = jev.noul_state(a) if a is not None else "unknown"
    return heuristic if st == "unknown" else st == "yes"


def xref_confidence(tp: float | None, pairs: Iterable[jev.Answer]) -> float | None:
    """Row 3.11: the true-positive and strongest pairing probability, combined.

    ``XREF_TP_WEIGHT * p_tp + (1 - XREF_TP_WEIGHT) * max(p_pair)``, or
    whichever of the two exists. ``None`` when neither does, and the caller
    keeps today's weighted value.
    """
    probs = [a.probability for a in pairs]
    best = max(probs) if probs else None
    if tp is None and best is None:
        return None
    if tp is None:
        assert best is not None
        return _clip(best)
    if best is None:
        return _clip(tp)
    return _clip(XREF_TP_WEIGHT * tp + (1 - XREF_TP_WEIGHT) * best)
