"""The typed-decision model client (Jev, from TypeSafe). (#3710, #3711)

audit-core makes no generative-model calls, and this module does not change
that. Jev is a *non-generative* model: it takes a state (text or JSON) and a
set of typed questions, and returns, in one parallel pass, a probability per
question. Three primitives:

* **Noul**: the probability in [0, 1] that a proposition holds;
* **Choice**: one label out of a closed set, with a probability per label and a
  confidence;
* **Score**: one level on an ordered 2 to 10 level rubric, with a distribution
  over the levels and the expected level.

The framework judges in ~240 places with a regex, a keyword table or a token
overlap (``openwiki/integrations/jev.md``). This client lets a producer ask the same
question of the code itself and get a calibrated answer. It is the ONE place
audit-core talks to TypeSafe, and everything about how an answer may be used
is enforced here or by :mod:`audit_core.validate`, not left to each consumer:

* **Opt-in twice.** The tool sends target source to a third party. Without
  ``TYPESAFE_API_KEY`` every call returns no answers and a ``skippedReason``,
  and no request is attempted (#3849). Without the ``typesafe-sdk`` package the
  same, unless a test installs a transport.
* **A probability is a ranking signal, never a verdict.** Nothing here sets a
  status, ``verified``, ``poc.verified``, ``matchesRiskCluster`` or
  ``recordKind``. A consumer reads an answer as one more observed signal, and a
  low-confidence answer lands as ``unknown`` (:func:`noul_state`,
  :func:`choice_label`), never as the more probable option, because "empty is
  not clean" applies to a model answer too.
* **Every answer is on the record.** Each answer becomes a ``JevDecision`` in
  ``<audit-output>/jev-decisions.json`` with the question, the answer, the
  probability, the model version, a digest of the state, and the consumer field
  it fed (#3855). The consuming field carries the decision id under a ``jev``
  key, and ``validate`` checks that every id resolves (#3874).
* **Redacted state only.** The state passes the redaction guard before it is
  digested, cached or sent. Asking an external API whether a string is a secret
  is itself the leak.
* **Capped, never truncated.** A state over :data:`MAX_STATE_CHARS` is not sent
  at all; it returns a ``skippedReason`` naming the cap. A truncated body would
  return a confident answer about code the model never saw.
* **One request per state, cached.** All the questions about one state go in
  one request, and the raw response is cached under ``<audit-output>/jev-cache/``
  keyed on (state, questions, model), so a re-run of a phase sends nothing
  (#3881).

A run with no key is byte-identical to a run before this module existed: the
``jev`` key a consumer writes is only ever written beside an answer, and
:meth:`audit_core.models._Artefact.to_dict` drops an empty one.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

#: The environment variable that turns the tool on. Same name the SDK reads.
API_KEY_ENV = "TYPESAFE_API_KEY"

#: The model every request asks for. Pinned here so that it is one constant the
#: cache key and every decision record carry: a model change invalidates the
#: cache by construction and is visible on the record. ``AUDIT_CORE_JEV_MODEL``
#: overrides it for a run (an engagement that wants to pin a dated release).
DEFAULT_MODEL = "jev-latest"

#: The state cap, in characters, shared by the client and
#: :mod:`audit_core.jev_state`. About 30k tokens, the per-file size jevscan
#: measured as still answering well. Over the cap the state is NOT sent.
MAX_STATE_CHARS = 120_000

#: Thresholds a probability must clear before it reads as a yes / no or a
#: Choice label. Between the two Noul thresholds the answer is ``unknown``.
#: These are the conservative defaults; nothing downstream weights an answer
#: until bugbench has measured the trade-off (``bugbench --jev-field``, #3879).
NOUL_YES = 0.7
NOUL_NO = 0.3
CHOICE_MIN_CONFIDENCE = 0.7

#: Requests in flight at once in :func:`ask_many`.
MAX_CONCURRENCY = 8

DECISIONS_FILE = "jev-decisions.json"
CACHE_DIR = "jev-cache"

_PHASE_DIR_RE = re.compile(r"^p\d+[a-z]?_")


# ── questions ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Noul:
    """A yes/no question. ``true`` / ``false`` optionally describe the outcomes."""

    instructions: str
    true: str | None = None
    false: str | None = None

    primitive = "noul"

    def wire(self) -> dict:
        out: dict[str, Any] = {"type": "noul", "instructions": self.instructions}
        criteria = {k: v for k, v in (("true", self.true), ("false", self.false)) if v}
        if criteria:
            out["criteria"] = criteria
        return out


@dataclass(frozen=True, slots=True)
class Choice:
    """One label out of ``options`` (label to description, or ``None``)."""

    instructions: str
    options: tuple[tuple[str, str | None], ...]

    primitive = "choice"

    @classmethod
    def of(cls, instructions: str,
           options: Mapping[str, str | None] | Sequence[str]) -> Choice:
        if isinstance(options, Mapping):
            pairs = tuple((str(k), v) for k, v in options.items())
        else:
            pairs = tuple((str(k), None) for k in options)
        return cls(instructions, pairs)

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(k for k, _ in self.options)

    def wire(self) -> dict:
        return {"type": "choice", "instructions": self.instructions,
                "criteria": dict(self.options)}


@dataclass(frozen=True, slots=True)
class Score:
    """An ordered rubric: ``levels[0]`` is the lowest level, one per score."""

    instructions: str
    levels: tuple[str, ...]

    primitive = "score"

    def wire(self) -> dict:
        return {"type": "score", "instructions": self.instructions,
                "criteria": list(self.levels)}


Question = Noul | Choice | Score

#: One ``(state, questions, consumer)`` request for :func:`ask_many`. Typed
#: loosely on purpose: callers assemble the question dict and the consumer
#: mapping dynamically, and each element is checked where :func:`ask` uses it.
Request = tuple[Any, Mapping[str, Any], Any]


# ── answers ────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Answer:
    """One typed answer, already recorded under :attr:`decisionId`.

    ``value`` is the Noul probability, the Choice label, or the Score's
    expected level (a float that may fall between integer levels).
    ``probability`` is the Noul probability, or the probability of the chosen
    Choice label, or the probability of the most likely Score level.
    """

    name: str
    primitive: str
    value: Any
    probability: float
    confidence: float
    probabilities: Mapping[str, float]
    modelVersion: str
    stateDigest: str
    decisionId: str

    @property
    def level(self) -> int:
        """The most probable Score level (ties go to the lower level)."""
        if self.primitive != "score" or not self.probabilities:
            return -1
        best = max(self.probabilities.items(), key=lambda kv: (kv[1], -int(kv[0])))
        return int(best[0])

    def record(self, **extra: Any) -> dict:
        """The ``jev`` object a consumer writes beside the value it fed.

        ``extra`` carries what the consumer wants beside it, e.g.
        ``heuristicValue`` (the keyword answer the model sits beside).
        """
        out: dict[str, Any] = {
            "decisionId": self.decisionId,
            "primitive": self.primitive,
            "answer": self.value,
            "probability": round(self.probability, 4),
        }
        if self.primitive != "noul":
            out["confidence"] = round(self.confidence, 4)
        out.update(extra)
        return out


@dataclass(frozen=True, slots=True)
class JevResult:
    """What one :func:`ask` returns.

    ``answers`` is ``None`` when no request was made or it failed, and then
    ``skippedReason`` says why. A consumer that gets ``None`` keeps today's
    behaviour exactly; that is the degradation contract.
    """

    answers: Mapping[str, Answer] | None
    skippedReason: str = ""

    def __bool__(self) -> bool:
        return self.answers is not None

    def get(self, name: str) -> Answer | None:
        return (self.answers or {}).get(name)


# ── gate ───────────────────────────────────────────────────────────────────

#: ``(state, wire_questions, model) -> raw response dict`` with ``model`` and
#: ``answers`` keys, the SDK's ``SystemOneResponse`` dumped to JSON.
Transport = Callable[[Any, dict, str], dict]

_transport_override: Transport | None = None
_lock = threading.Lock()
_memo: dict[str, dict] = {}


def set_transport(transport: Transport | None) -> None:
    """Install a transport (tests, or an operator proxy). ``None`` restores the SDK."""
    global _transport_override
    _transport_override = transport
    _memo.clear()


def model_name() -> str:
    return os.environ.get("AUDIT_CORE_JEV_MODEL") or DEFAULT_MODEL


def _sdk_available() -> bool:
    try:
        import typesafe_sdk  # noqa: F401
    except ImportError:
        return False
    return True


def skip_reason() -> str:
    """Why a call would be skipped right now, or ``""`` when it would be sent.

    The strings are read by someone deciding whether a phase used the model,
    so each one names the missing piece and how to supply it.
    """
    if not os.environ.get(API_KEY_ENV):
        return (f"Jev is off: {API_KEY_ENV} is not set. The model sends target "
                f"source to TypeSafe, so it runs only when the key is set.")
    if _transport_override is None and not _sdk_available():
        return ("Jev is off: the typesafe-sdk package is not installed. "
                "Install it with: pip install audit-core[jev].")
    return ""


def enabled() -> bool:
    return not skip_reason()


def _sdk_transport(state: Any, questions: dict, model: str) -> dict:
    from typesafe_sdk import TypeSafeClient

    with TypeSafeClient() as client:
        response = client.system_one(state=state, questions=questions, model=model)
    return response.model_dump(mode="json")


# ── digests and paths ──────────────────────────────────────────────────────


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _digest(*parts: Any) -> str:
    return hashlib.sha256(_canonical(list(parts)).encode()).hexdigest()


def audit_root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for *output_dir*, which may be a phase directory.

    Producers are handed their phase directory (``…/p3_automated_triage``);
    the decision record and the cache live once per run, at the root, like
    ``tool-defects.json``.
    """
    if output_dir is None:
        return None
    p = Path(output_dir)
    return p.parent if _PHASE_DIR_RE.match(p.name) else p


def _prepare_state(state: Any) -> tuple[Any, str]:
    """Redact, then measure. Returns ``(state, skippedReason)``."""
    from audit_core.redact import redact_obj

    clean = redact_obj(state)
    if isinstance(clean, str):
        clean = str(clean)
    size = len(clean) if isinstance(clean, str) else len(_canonical(clean))
    if size > MAX_STATE_CHARS:
        return clean, (
            f"Jev was not asked: the state is {size} characters, over the "
            f"{MAX_STATE_CHARS}-character cap. The state is not truncated, "
            f"because an answer about part of the code would read as an answer "
            f"about all of it.")
    return clean, ""


# ── the call ───────────────────────────────────────────────────────────────


def _cache_path(root: Path | None, key: str) -> Path | None:
    return None if root is None else root / CACHE_DIR / f"{key}.json"


def _fetch(state: Any, wire: dict, model: str, root: Path | None) -> tuple[dict | None, str]:
    # The questions go in as an ordered list of pairs: canonical JSON sorts
    # object keys, and the question order is part of the request. (#3881)
    key = _digest(state, list(wire.items()), model)
    with _lock:
        hit = _memo.get(key)
    if hit is not None:
        return hit, ""
    path = _cache_path(root, key)
    if path is not None and path.is_file():
        try:
            raw = json.loads(path.read_text())
            with _lock:
                _memo[key] = raw
            return raw, ""
        except (OSError, ValueError):
            pass
    transport = _transport_override or _sdk_transport
    try:
        raw = transport(state, wire, model)
    except Exception as exc:  # noqa: BLE001 - any transport failure degrades
        return None, f"Jev request failed ({type(exc).__name__}): {str(exc)[:200]}"
    if not isinstance(raw, dict) or not isinstance(raw.get("answers"), dict):
        return None, "Jev returned a response with no answers object."
    with _lock:
        _memo[key] = raw
    if path is not None:
        from audit_core.artifact_io import atomic_write_text
        from audit_core.filelock import artifact_lock

        path.parent.mkdir(parents=True, exist_ok=True)
        with artifact_lock(path):
            atomic_write_text(path, json.dumps(raw, indent=2, sort_keys=True) + "\n")
    return raw, ""


def _parse(name: str, q: Question, raw: Mapping, model: str, state_digest: str,
           consumer: str) -> Answer | None:
    if not isinstance(raw, Mapping):
        return None
    try:
        if q.primitive == "noul":
            p = float(raw["noul"])
            value: Any = p
            conf = abs(p - 0.5) * 2
            probs: dict[str, float] = {"true": p, "false": 1 - p}
        elif q.primitive == "choice":
            probs = {str(k): float(v) for k, v in (raw.get("probabilities") or {}).items()}
            value = str(raw["choice"])
            p = probs.get(value, float(raw.get("confidence", 0.0)))
            conf = float(raw.get("confidence", p))
        else:
            probs = {str(k): float(v) for k, v in (raw.get("probabilities") or {}).items()}
            value = float(raw["score"])
            p = max(probs.values()) if probs else 0.0
            conf = float(raw.get("confidence", p))
    except (KeyError, TypeError, ValueError):
        return None
    did = "JEV-" + _digest(state_digest, name, q.wire(), consumer)[:16]
    return Answer(name=name, primitive=q.primitive, value=value, probability=p,
                  confidence=conf, probabilities=probs, modelVersion=model,
                  stateDigest=state_digest, decisionId=did)


def ask(
    state: Any,
    questions: Mapping[str, Question],
    *,
    output_dir: Path | str | None = None,
    consumer: str | Mapping[str, str] = "",
    phase: str = "",
) -> JevResult:
    """Ask every question in *questions* about *state*, in one request.

    *consumer* names the artifact field each answer feeds, as
    ``"<artifact path>#<field path>"``; a single string is suffixed with the
    question name, a mapping names each question's consumer. Every answer is
    written to ``jev-decisions.json`` under the run root before it is returned,
    so a consumer cannot use an answer that is not on the record.
    """
    reason = skip_reason()
    if reason:
        return JevResult(None, reason)
    if not questions:
        return JevResult(None, "Jev was not asked: no questions.")
    clean, reason = _prepare_state(state)
    if reason:
        return JevResult(None, reason)
    model = model_name()
    wire = {name: q.wire() for name, q in questions.items()}
    root = audit_root(output_dir)
    raw, reason = _fetch(clean, wire, model, root)
    if raw is None:
        return JevResult(None, reason)
    served = str(raw.get("model") or model)
    state_digest = _digest(clean)
    answers: dict[str, Answer] = {}
    decisions: list[dict] = []
    for name, q in questions.items():
        target = (consumer.get(name, "") if isinstance(consumer, Mapping)
                  else (f"{consumer}.{name}" if consumer else ""))
        a = _parse(name, q, raw["answers"].get(name), served, state_digest, target)
        if a is None:
            continue
        answers[name] = a
        decisions.append(_decision_dict(a, q, target, phase))
    if root is not None and decisions:
        record_decisions(root, decisions)
    return JevResult(answers, "" if answers else "Jev answered none of the questions.")


def ask_many(
    requests: Iterable[Request],
    *,
    output_dir: Path | str | None = None,
    phase: str = "",
) -> list[JevResult]:
    """:func:`ask` over many ``(state, questions, consumer)``, concurrently.

    Results come back in request order. With the tool off, every result is the
    same skip and no thread is started.
    """
    reqs = list(requests)
    reason = skip_reason()
    if reason:
        return [JevResult(None, reason) for _ in reqs]
    if len(reqs) <= 1:
        return [ask(s, q, output_dir=output_dir, consumer=c, phase=phase) for s, q, c in reqs]
    with ThreadPoolExecutor(max_workers=MAX_CONCURRENCY) as pool:
        futures = [pool.submit(ask, s, q, output_dir=output_dir, consumer=c, phase=phase)
                   for s, q, c in reqs]
        return [f.result() for f in futures]


# ── reading an answer ──────────────────────────────────────────────────────


def noul_state(answer: Answer | None, *, yes: float = NOUL_YES, no: float = NOUL_NO) -> str:
    """``"yes"`` / ``"no"`` / ``"unknown"``. Between the thresholds is unknown."""
    if answer is None:
        return "unknown"
    if answer.probability >= yes:
        return "yes"
    if answer.probability <= no:
        return "no"
    return "unknown"


def choice_label(answer: Answer | None, *, min_confidence: float = CHOICE_MIN_CONFIDENCE,
                 unknown: str = "unknown") -> str:
    """The chosen label when its confidence clears the bar, else *unknown*."""
    if answer is None or answer.confidence < min_confidence:
        return unknown
    return str(answer.value)


# ── the decision record ────────────────────────────────────────────────────


def _decision_dict(a: Answer, q: Question, consumer: str, phase: str) -> dict:
    from audit_core.models import JevDecision

    d = JevDecision(
        id=a.decisionId,
        phase=phase,
        question=q.instructions,
        name=a.name,
        primitive=a.primitive,
        options=list(q.labels) if isinstance(q, Choice) else [],
        levels=list(q.levels) if isinstance(q, Score) else [],
        answer=a.value,
        probability=round(a.probability, 6),
        probabilities={k: round(v, 6) for k, v in a.probabilities.items()},
        confidence=round(a.confidence, 6),
        modelVersion=a.modelVersion,
        stateDigest=a.stateDigest,
        consumer=consumer,
    )
    return asdict(d)


def decisions_path(output_dir: Path | str) -> Path:
    root = audit_root(output_dir)
    assert root is not None
    return root / DECISIONS_FILE


def load_decisions(output_dir: Path | str | None) -> dict:
    """The run's decision record, or an empty one. Never raises."""
    empty: dict = {"decisions": []}
    if output_dir is None:
        return empty
    try:
        data = json.loads(decisions_path(output_dir).read_text(errors="replace"))
    except (OSError, ValueError):
        return empty
    if not isinstance(data, dict) or not isinstance(data.get("decisions"), list):
        return empty
    return data


def record_decisions(output_dir: Path | str, decisions: Sequence[dict]) -> dict:
    """Merge *decisions* into the run's record, under the shared artifact lock.

    Ids are deterministic over (state, question, consumer), so a re-run of a
    phase replaces its own records rather than appending duplicates, and two
    phases writing to the same run keep both.
    """
    from audit_core.artifact_io import atomic_write_text
    from audit_core.filelock import artifact_lock

    path = decisions_path(output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with artifact_lock(path):
        data = load_decisions(output_dir)
        rows = {str(r.get("id")): r for r in data["decisions"] if isinstance(r, dict)}
        for d in decisions:
            rows[str(d["id"])] = d
        ordered = sorted(rows.values(), key=lambda r: (str(r.get("phase", "")), str(r.get("id"))))
        data = {
            "decisions": ordered,
            "modelVersions": sorted({str(r.get("modelVersion", "")) for r in ordered} - {""}),
        }
        atomic_write_text(path, json.dumps(data, indent=2) + "\n")
        atomic_write_text(path.with_suffix(".md"), render_decisions(data))
    return data


def render_decisions(data: Mapping) -> str:
    rows = [r for r in data.get("decisions") or [] if isinstance(r, Mapping)]
    lines = [
        "# Jev decisions",
        "",
        f"{len(rows)} typed answer(s) from {', '.join(data.get('modelVersions') or []) or 'no model'}. "
        "Each answer is a ranking signal, not a verdict.",
        "",
        "| id | phase | primitive | answer | p | consumer |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        ans = r.get("answer")
        if isinstance(ans, float):
            ans = f"{ans:.3f}"
        lines.append(
            f"| {r.get('id')} | {r.get('phase') or '-'} | {r.get('primitive')} | "
            f"{ans} | {float(r.get('probability') or 0):.3f} | {r.get('consumer') or '-'} |")
    return "\n".join(lines) + "\n"


def coverage_note(output_dir: Path | str | None) -> str:
    """The one sentence the Phase 8 report owes its reader, or ``""``. (#3869)

    A run that sent target source to a third-party model says so in
    ``coverageLimitations``. The note describes usage only. It never states or
    changes a verdict.
    """
    rows = [r for r in load_decisions(output_dir).get("decisions") or [] if isinstance(r, dict)]
    if not rows:
        return ""
    models = sorted({str(r.get("modelVersion") or "") for r in rows} - {""}) or ["an unnamed model"]
    return (
        f"This audit used the Jev typed-decision model ({', '.join(models)}) for "
        f"{len(rows)} answer(s). Target source was sent to TypeSafe to get them. "
        f"Each answer is a ranking signal, not a verdict. See jev-decisions.json")


# ── decision ids carried by artifacts ──────────────────────────────────────


def decision_ids_in(obj: Any, path: str = "") -> Iterable[tuple[str, str]]:
    """Every ``(field path, decision id)`` an artifact carries under a ``jev`` key."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            here = f"{path}.{k}" if path else str(k)
            if k == "jev":
                yield from _ids_of(v, here)
            else:
                yield from decision_ids_in(v, here)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from decision_ids_in(v, f"{path}[{i}]")


def _ids_of(v: Any, path: str) -> Iterable[tuple[str, str]]:
    if isinstance(v, Mapping):
        if isinstance(v.get("decisionId"), str) and v["decisionId"]:
            yield path, v["decisionId"]
        for k, sub in v.items():
            if k != "decisionId":
                yield from _ids_of(sub, f"{path}.{k}")
    elif isinstance(v, list):
        for i, sub in enumerate(v):
            yield from _ids_of(sub, f"{path}[{i}]")


def strip_empty_jev(obj: Any) -> Any:
    """Drop every empty ``jev`` key, so a keyless run's artifacts are unchanged."""
    from audit_core.models import _strip_empty_jev

    return _strip_empty_jev(obj)


@dataclass
class Session:  # mutable builder: collects skip reasons across one producer run
    """Convenience for a producer that asks many questions in one run.

    Holds the output dir and phase, and collects the distinct skip reasons so
    the producer can record one ``skippedReason`` instead of one per call.
    """

    output_dir: Path | str | None = None
    phase: str = ""
    skipped: list[str] = field(default_factory=list)

    @property
    def on(self) -> bool:
        return enabled()

    def ask(self, state: Any, questions: Mapping[str, Question],
            consumer: str | Mapping[str, str] = "") -> JevResult:
        r = ask(state, questions, output_dir=self.output_dir, consumer=consumer, phase=self.phase)
        if not r and r.skippedReason and r.skippedReason not in self.skipped:
            self.skipped.append(r.skippedReason)
        return r

    def ask_many(self, requests: Iterable[Request]
                 ) -> list[JevResult]:
        out = ask_many(requests, output_dir=self.output_dir, phase=self.phase)
        for r in out:
            if not r and r.skippedReason and r.skippedReason not in self.skipped:
                self.skipped.append(r.skippedReason)
        return out

    @property
    def skippedReason(self) -> str:
        return "; ".join(self.skipped)
