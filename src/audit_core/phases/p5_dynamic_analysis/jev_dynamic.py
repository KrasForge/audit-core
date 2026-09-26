"""Phase 5's typed-decision questions, thresholds and state. (#3717)

Phase 5 makes a handful of judgements with a string comparison or a fixed
table: every non-duplicate invariant is "test-worthy", every non-stub
``[FAIL]`` is a High violation, a violation joins a finding only on an exact
title, a gas hotspot's grade is a function of its regex kind. The typed model
(:mod:`audit_core.jev`) answers each of those from the code, and this module is
where Phase 5 keeps the questions, the bench thresholds and the state
assembly, so the eleven producers that ask them word them once.

Every answer is a ranking signal or a proposal (``docs/jev-integration.md``
§2.3). Nothing here reads or writes the hard evidence of §2.5: a z3
``tautology`` / ``contradiction`` verdict, ``pocRuns[].status``, a measured
delta, a kill count, the stub and sentinel filters. Those run first and stay
as they are; the model sees their output and sits beside it.

The shells call :func:`session` with whatever ``output_dir`` they were handed.
Phase 5 producers are split between receiving the audit root and receiving the
``p5_dynamic_analysis`` directory (#2290), and :func:`root` normalises both, so
``jev-decisions.json`` always lands at the root.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Choice, JevAnswer, Noul, Score

PHASE = "p5"

# ── bench thresholds ─────────────────────────────────────────────────────────
# Every value below is a PROVISIONAL default until it is measured on bugbench
# (docs/jev-integration.md §2.7). A Choice below its threshold lands as
# ``unknown`` (§2.4) and the heuristic value stands.

#: 5.1: a paraphrase-duplicate proposal needs this confidence.
PARAPHRASE_TAU = 0.7
#: 5.2: the model's lane replaces the category lookup at this confidence.
LANE_TAU = 0.7
#: 5.3: a "same property?" pair at or above this is a merge proposal.
SAME_PROPERTY_TAU = 0.7
#: 5.6 / 5.7: a counterexample class below this confidence is ``unknown``.
TRIAGE_TAU = 0.6
#: 5.10: a finding-join proposal needs this confidence.
FINDING_JOIN_TAU = 0.7
#: 5.11: an invariant is paired with a run at this confidence.
RUN_MATCH_TAU = 0.7
#: 5.12: the model's favoured party replaces the name-based one at this.
ROUNDING_TAU = 0.7
#: 5.13: below this growth probability a hotspot is not attacker-growable.
GAS_GROWTH_TAU = 0.5
#: 5.14: a divergence cause below this confidence is ``unknown``.
DIVERGENCE_TAU = 0.6
#: 5.14: at or above this a surviving mutant reads as likely equivalent. It
#: stays listed as surviving either way; the reading is advisory.
EQUIVALENT_MUTANT_TAU = 0.7

#: A Choice over candidates (earlier invariants, findings, runs) carries at
#: most this many labels plus ``none``. The model accepts 255.
MAX_CANDIDATES = 200

# ── the shell's handle ───────────────────────────────────────────────────────


def root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for *output_dir*, whichever convention it uses."""
    if output_dir is None:
        return None
    from audit_core.phase_inputs import audit_root

    return audit_root(Path(output_dir))


def session(output_dir: Path | str | None) -> jev.JevSession:
    """A Phase 5 session writing ``jev-decisions.json`` at the audit root."""
    return jev.session(root(output_dir), phase=PHASE)


def stamp(ans: JevAnswer, /, **extra: Any) -> dict:
    """The provenance a consumer records beside the value an answer fed.

    *extra* carries what the consumer read off the answer (``answer``) and the
    value it replaced or kept (``heuristicValue``).
    """
    return {**ans.provenance(), **extra}


# ── state assembly ───────────────────────────────────────────────────────────

_SOL_LOCUS_RE = re.compile(r"([\w./-]+\.(?:sol|vy|rs|cairo|move))(?::(\d+))?")
_FN_BEFORE_PAREN_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*\(")


def locus_of(record: Mapping | None) -> tuple[str, str | int] | None:
    """``(file, function-or-line)`` named anywhere on an upstream record.

    Invariant and finding records carry their location in several shapes:
    ``locus: "src/V.sol:42"``, ``location``, ``file`` + ``line``, or a p2
    ``related`` operand such as ``"unPauseMarket (contracts/RCTreasury.sol)"``.
    The first one that names a source file wins; a record naming none gets
    ``None`` and is asked about from its text alone.
    """
    if not isinstance(record, Mapping):
        return None
    file = str(record.get("file") or "")
    line = record.get("line")
    if file and isinstance(line, int) and line > 0:
        return file, line
    fields = [record.get("locus"), record.get("location"), record.get("function")]
    fields += list(record.get("related") or []) if isinstance(record.get("related"), list) else []
    for raw in fields:
        text = str(raw or "")
        m = _SOL_LOCUS_RE.search(text)
        if not m:
            continue
        if m.group(2):
            return m.group(1), int(m.group(2))
        fn = _FN_BEFORE_PAREN_RE.match(text)
        if fn:
            return m.group(1), fn.group(1)
    return None


def code_state(repo: Path | str | None, file: str, where: str | int | None,
               facts: Mapping[str, Any]) -> dict:
    """*facts*, plus the function body and contract context when they resolve.

    A question about an invariant or a violation is still worth asking when
    its code cannot be found (the text is the state then); what must never
    happen is a truncated body, which :func:`jev_state.function_state` refuses.
    """
    if repo is not None and file and where is not None and where != "":
        from audit_core.jev_state import function_state

        st = function_state(repo, file, where, context=dict(facts))
        if not st.get("skippedReason"):
            return st
    return dict(facts)


def record_state(repo: Path | str | None, record: Mapping | None,
                 facts: Mapping[str, Any]) -> dict:
    """:func:`code_state` at the locus :func:`locus_of` finds on *record*."""
    loc = locus_of(record)
    if loc is None:
        return dict(facts)
    return code_state(repo, loc[0], loc[1], facts)


def group_key(record: Mapping | None) -> str:
    """The file an upstream record belongs to, ``""`` when it names none."""
    loc = locus_of(record)
    return loc[0] if loc else ""


# ── questions ────────────────────────────────────────────────────────────────

#: 5.1 — is this invariant something a harness can evaluate at all?
TEST_WORTHY = Noul(
    "Is this invariant a checkable state predicate over contract state: a "
    "condition a fuzzer or prover can evaluate on the deployed contracts after "
    "any sequence of calls?",
    true="It names contract state and a relation that must hold over it",
    false="It is prose about intent, process, off-chain behaviour or an "
          "assumption, so there is nothing to evaluate",
)


def paraphrase_question(earlier: Mapping[str, str]) -> Choice:
    """5.1 — which earlier invariant (label → text) this one restates, or none."""
    return Choice(
        "Which earlier invariant does this invariant restate in different "
        "words, so that checking one checks the other? Answer none if it states "
        "a different property.",
        {**dict(earlier), "none": "It states a property no earlier invariant states"},
    )


#: 5.2 — the 5C lanes ``_assign_testing_lane`` chooses between.
TESTING_LANES: dict[str, str] = {
    "5C.3": "Foundry invariant test: a single-contract accounting, solvency or "
            "safety predicate checked after every call",
    "5C.5": "deep stateful fuzzing: a multi-step, economic, lifecycle or "
            "state-machine property that needs long call sequences",
    "5C.7": "formal verification: a bounded mathematical or range property a "
            "prover can discharge",
    "5C.8": "adversarial harness: an authorisation property checked by calling "
            "as an unprivileged actor",
}
TESTING_LANE = Choice(
    "Which testing lane checks this invariant best?", TESTING_LANES)

#: 5.3 / 5.4 / 5.5 — the fuzzing order inside a pool the framework already
#: bounded (an evidence tier, the derived set, the contingent pool).
FUZZ_PRIORITY = Score(
    "How likely is it that fuzzing this property on this target finds a real, "
    "high-impact bug? Rank for the order in which to fuzz it.",
    ["negligible", "low", "moderate", "high", "critical"],
)


def same_property_question(a: str, b: str) -> Noul:
    """5.3 — do the two consolidated entries *a* and *b* state one property?"""
    return Noul(
        f"Do {a} and {b} state the same property of the contract in different "
        f"words, so that checking one checks the other?")


#: 5.6 / 5.7 — why a property check failed. Shared by every p5 producer that
#: turns a failure into a violation row, and by the forge result parser.
COUNTEREXAMPLE_CLASSES: dict[str, str] = {
    "real-breach": "the contract really violates the property on a reachable "
                   "call sequence",
    "harness-setup": "the harness or its setUp is wrong: a deploy, a mock, a "
                     "funding step or a revert before any property call",
    "unrealistic-precondition": "the failing sequence needs a state no real "
                                "actor can reach, such as an impossible "
                                "balance or a privileged call by an attacker",
    "assertion-bug": "the property expression itself is wrong: it asserts "
                     "something the protocol never promised",
    "fee/donation-sink": "a fee, a donation or a direct transfer moved value "
                         "the property's ghost accounting does not track",
}
COUNTEREXAMPLE_TRIAGE = Choice(
    "Why did this property check fail?", COUNTEREXAMPLE_CLASSES)

#: 5.8 — may versus must for an SMTChecker diagnostic.
SMT_REACHABLE = Noul(
    "Is this SMTChecker counterexample reachable from a real transaction "
    "sequence, rather than a spurious result of the checker's "
    "over-approximation?")

#: 5.8 — the vacuity the ``assert true`` regex cannot see.
CERTORA_VACUOUS = Noul(
    "Is this CVL rule vacuous for a reason not visible in its assert, for "
    "example an unsatisfiable require set, or an assertion that cannot fail "
    "given its preconditions?")

#: 5.9 — two result rows that differ only in how they were reported.
SAME_OBSERVATION = Noul(
    "Do these two result rows record the same observation, the same property "
    "failing or passing for the same reason, only reported by a different "
    "tool or with different counterexample formatting?")


def finding_join_question(findings: Mapping[str, str]) -> Choice:
    """5.10 — which existing finding (id → title) a violation demonstrates."""
    return Choice(
        "Which existing finding does this dynamic violation demonstrate? "
        "Answer none if it is a different issue.",
        {**dict(findings), "none": "The violation demonstrates no listed finding"},
    )


def run_match_question(runs: Mapping[str, str]) -> Choice:
    """5.11 — which run (label → property / test name) checks an invariant."""
    return Choice(
        "Which test run checks this invariant? Answer none if no listed run "
        "checks it.",
        {**dict(runs), "none": "No listed run checks this invariant"},
    )


#: 5.12 — the favoured party, from the body and the measured direction.
ROUNDING_CREDITS = Choice(
    "The value this function computes rounds in the measured direction. Whose "
    "balance does that value credit?",
    {
        "caller": "the value is paid or credited to the caller (assets out, "
                  "shares minted to the caller)",
        "protocol": "the value is owed to the protocol (assets in, shares "
                    "burned, a fee or debt the caller pays)",
        "undetermined": "the body does not settle who the value credits",
    },
)

#: 5.13 — who can grow the structure, and whether a stuck call recovers.
GAS_GROWTH = Noul(
    "Can an unprivileged caller grow the structure this code iterates or "
    "writes until the call exceeds the block gas limit?")
GAS_RECOVERY = Noul(
    "If this call runs out of gas, can a caller recover: shrink the structure, "
    "process it in pages, or reach the locked value another way?")
#: The Score's levels ARE the severity labels, lowest first.
GAS_SEVERITY_LEVELS = ("low", "medium", "high")
GAS_SEVERITY = Score(
    "How severe is this gas or denial-of-service hotspot on this target?",
    list(GAS_SEVERITY_LEVELS))

#: 5.14 — which pass is wrong when the kill-rate and discharge disagree.
DIVERGENCE_CAUSES: dict[str, str] = {
    "kill-rate-wrong": "the mutation measurement is wrong: the harness does not "
                       "encode the invariant, or no mutant reached its state",
    "discharge-wrong": "the discharge verdict is wrong: its abstraction dropped "
                       "or added a constraint",
    "both-consistent-different-scope": "both are right about different scopes: "
                                       "the mutants and the abstraction cover "
                                       "different behaviour",
    "unknown": "the evidence does not settle it",
}
DIVERGENCE_CAUSE = Choice(
    "The mutation kill-rate and the discharge verdict disagree about this "
    "invariant. Which pass is wrong?", DIVERGENCE_CAUSES)

#: 5.14 — the equivalent-mutant problem.
EQUIVALENT_MUTANT = Noul(
    "Is this mutant semantically equivalent to the original code: does it "
    "produce the same observable behaviour for every input?")


def capped(options: Mapping[str, str]) -> dict[str, str]:
    """The first :data:`MAX_CANDIDATES` options, in their given order."""
    return dict(list(options.items())[:MAX_CANDIDATES])


# ── 5.6 / 5.7: counterexample triage, shared by every violation producer ─────


def _get(row: Any, key: str) -> Any:
    return row.get(key) if isinstance(row, dict) else getattr(row, key, None)


def _set(row: Any, key: str, value: Any) -> None:
    if isinstance(row, dict):
        row[key] = value
    else:
        setattr(row, key, value)


#: How much of the tool's own output around one failure goes into the state.
#: A window, not the whole log: the shrunk sequence and the revert reason sit
#: beside the failure's name, and an 1800s campaign log would blow the cap.
FAILURE_WINDOW_CHARS = 6000

_CALLDATA_RE = re.compile(r"calldata=\s*([A-Za-z_]\w*)\(")
_VERDICT_LINE_RE = re.compile(r"^\s*\[(?:PASS|FAIL)", re.MULTILINE)


def failure_block(raw: str, name: str) -> str:
    """The tool output for the failure named *name*, from its ``[FAIL`` head.

    Foundry prints a stateful-invariant break as the ``[FAIL …]`` head, then
    the shrunk ``[Sequence]``, then the name; a unit failure puts the name on
    the head's line. Starting at the head before the name covers both.
    """
    if not raw or not name:
        return ""
    at = raw.find(name)
    if at == -1:
        return ""
    head = raw.rfind("[FAIL", 0, at)
    start = raw.rfind("\n", 0, head if head != -1 else at) + 1
    nxt = _VERDICT_LINE_RE.search(raw, at + len(name))
    end = nxt.start() if nxt else len(raw)
    return raw[start:min(end, start + FAILURE_WINDOW_CHARS)]


def _harness_functions(repo: Path | str | None, names: list[str]) -> dict[str, str]:
    """Bodies of the named functions in the generated harness files."""
    if repo is None or not names:
        return {}
    from audit_core.jev_state import function_body
    from audit_core.runner import audit_core_test_dir

    out: dict[str, str] = {}
    try:
        files = sorted(audit_core_test_dir(Path(repo)).glob("*.sol"))
    except OSError:
        return {}
    for path in files:
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for name in names:
            if not name or name in out or f"function {name}" not in text:
                continue
            fn = function_body(text, name)
            if fn is not None:
                out[name] = fn["source"]
    return out


def counterexample_state(row: Any, *, repo: Path | str | None = None,
                         raw_output: str = "", expression: str = "",
                         test_source: str = "") -> dict:
    """The 5.6 state: property, failure reason, shrunk sequence, handler source."""
    prop = str(_get(row, "property") or "")
    fn_name = prop.split("(")[0].split(".")[-1]
    block = failure_block(raw_output, prop)
    handlers = sorted(set(_CALLDATA_RE.findall(block)))
    bodies = _harness_functions(repo, [fn_name, *handlers])
    state: dict[str, Any] = {
        "property": prop,
        "tool": str(_get(row, "tool") or ""),
        "method": str(_get(row, "method") or ""),
        "failure": str(_get(row, "counterexample") or ""),
    }
    for key, value in (
        ("expression", expression),
        ("toolOutput", block),
        ("propertySource", test_source or bodies.pop(fn_name, "")),
        ("handlerFunctions", bodies),
    ):
        if value:
            state[key] = value
    # A formal tool's row names the source line it refuted (SMTChecker): the
    # function there is the code the counterexample is about.
    file, line = str(_get(row, "file") or ""), _get(row, "line")
    if file and isinstance(line, int) and line > 0:
        return code_state(repo, file, line, state)
    return state


def triage_counterexamples(
    rows: list[Any], *, repo: Path | str | None, output_dir: Path | str | None,
    consumer: str, raw_output: str = "",
    expressions: Mapping[str, str] | None = None,
    test_sources: Mapping[str, str] | None = None,
    extra_questions: Any = None,
    extra_state: Any = None,
) -> str:
    """5.6: class every violation row as a breach or a harness artefact. Shell.

    One Choice per row over :data:`COUNTEREXAMPLE_CLASSES`, with the property,
    its failure reason, the shrunk call sequence and the handler source in
    state. The answer lands on the row as ``triageClass`` (``unknown`` below
    :data:`TRIAGE_TAU`, never the most probable class) with its decision id
    under ``jev``. ``severity`` / ``result`` and the row count are untouched:
    the class is one more signal for the finding join and for the agent.

    The stub and sentinel filters have already run by the time rows reach this
    function, so a stub is never sent. Without the model nothing is written
    and the skip reason is returned for the caller to log. Rows are dicts or
    model objects; both are updated in place.

    *extra_questions*, a callable ``row -> {name: question}``, adds a
    producer's own advisory questions about the same state to the same request
    (one request per state); each answer is stamped under ``jev[name]`` and
    changes nothing else. *extra_state*, a callable ``row -> dict``, adds what
    only the producer knows about a row (forge's revert reason, the test and
    ``setUp`` source) to its state.
    """
    if not rows:
        return ""
    with session(output_dir) as js:
        if not js.enabled:
            return js.skippedReason
        items = []
        cons = []
        for row in rows:
            prop = str(_get(row, "property") or "")
            qs: dict[str, Any] = {"triageClass": COUNTEREXAMPLE_TRIAGE}
            extra = dict(extra_questions(row) if extra_questions else {})
            qs.update(extra)
            state = counterexample_state(
                row, repo=repo, raw_output=raw_output,
                expression=(expressions or {}).get(prop, ""),
                test_source=(test_sources or {}).get(prop, ""))
            if extra_state is not None:
                state.update({k: v for k, v in extra_state(row).items() if v})
            items.append((state, qs))
            key = f"{consumer}[{_get(row, 'tool') or ''}:{prop}]"
            cons.append({name: f"{key}.{'triageClass' if name == 'triageClass' else 'jev.' + name}"
                         for name in qs})
        results = js.ask_many(items, consumers=cons)
    reason = ""
    for row, res in zip(rows, results, strict=True):
        if not res.answers:
            reason = reason or res.skippedReason
            continue
        jev_rec = dict(_get(row, "jev") or {})
        for name, ans in res.answers.items():
            if name == "triageClass":
                _set(row, "triageClass", ans.label(TRIAGE_TAU))
            jev_rec[name] = stamp(ans)
        _set(row, "jev", jev_rec)
    return reason


__all__ = [
    "CERTORA_VACUOUS", "COUNTEREXAMPLE_CLASSES", "COUNTEREXAMPLE_TRIAGE",
    "DIVERGENCE_CAUSE", "DIVERGENCE_CAUSES", "DIVERGENCE_TAU",
    "EQUIVALENT_MUTANT", "EQUIVALENT_MUTANT_TAU", "FINDING_JOIN_TAU", "FUZZ_PRIORITY", "GAS_GROWTH",
    "GAS_GROWTH_TAU", "GAS_RECOVERY", "GAS_SEVERITY", "GAS_SEVERITY_LEVELS",
    "LANE_TAU", "MAX_CANDIDATES", "PARAPHRASE_TAU", "PHASE", "ROUNDING_CREDITS",
    "ROUNDING_TAU", "RUN_MATCH_TAU", "SAME_OBSERVATION", "SAME_PROPERTY_TAU",
    "SMT_REACHABLE", "TESTING_LANE", "TESTING_LANES", "TEST_WORTHY", "TRIAGE_TAU",
    "capped", "code_state", "finding_join_question", "group_key", "locus_of",
    "paraphrase_question", "record_state", "root", "run_match_question",
    "same_property_question", "session", "stamp", "triage_counterexamples",
]
