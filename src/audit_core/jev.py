"""The typed-decision model client (Jev, from TypeSafe). (#3710, #3711)

audit-core makes no LLM calls of its own: the agent driving it is the
reasoning layer. Jev is a different kind of model and the one exception worth
making. It does not generate text. It takes a *state* (text or JSON) and a set
of typed questions, answers all of them in one parallel pass, and returns a
label, a probability or a level:

* :class:`Noul`   — P(proposition holds), in [0, 1];
* :class:`Choice` — one of up to 255 labelled options, a probability per option
  and a confidence;
* :class:`Score`  — one level on an ordered 2-to-10 rubric, with the
  distribution over levels.

That is exactly the shape of the ~240 judgements the framework makes today with
a regex, a keyword ladder or an additive boost stack (``docs/jev-integration.md``
§1). This module is the one place audit-core talks to it, and it enforces the
contract every consumer relies on:

* **Off unless opted in twice.** The model sends target source to a third
  party. Without ``TYPESAFE_API_KEY`` (and without the ``typesafe-sdk`` package,
  unless a transport is injected) every call returns no answers and a
  ``skippedReason`` — the same graceful-degradation contract every other
  external tool follows — and no network call is attempted. (#3849, §2.6)
* **One request per state.** A consumer hands over a state and *all* its
  questions about that state; the client never sends the same body twice when
  one request can carry every question. (§2.2)
* **Capped, never truncated.** A state over :data:`STATE_CAP_CHARS` is refused
  with a ``skippedReason`` naming the cap. A silently truncated body would get
  a confident answer about code the model never saw.
* **Redacted before it leaves.** The state passes through
  :func:`audit_core.redact.redact_obj` first. Asking a third-party API whether
  something is a secret is itself the leak. (§2.5)
* **Cached.** Answers are cached under ``<output_dir>/jev-cache/`` keyed on
  (state, ordered questions, model version), so a re-run of a phase costs no
  request, and a model-version bump invalidates by construction. (#3881)
* **On the record.** Every answer becomes a :class:`~audit_core.models.JevDecision`
  in ``<output_dir>/jev-decisions.json`` with a stable id; the artifact field
  the answer fed carries that id (``jevDecisionId``), and ``validate`` checks
  that every id resolves. (#3855, #3874)
* **A ranking signal, never a verdict.** Nothing here sets ``status``,
  ``verified``, ``poc.verified``, ``matchesRiskCluster`` or ``recordKind``;
  those stay with the consumer, and a model answer never overwrites an
  auditor's or the agent's value. (§2.3)
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: The environment variable holding the TypeSafe API key. The same name the
#: SDK reads, so a key set for one is set for both.
API_KEY_ENV = "TYPESAFE_API_KEY"

#: The SDK's PyPI distribution and import names. They differ, which is the kind
#: of thing an install hint gets wrong: ``pip install typesafe-sdk`` provides
#: ``import typesafe_sdk`` (verified against typesafe-sdk 0.7.1). (#3887)
SDK_DISTRIBUTION = "typesafe-sdk"
SDK_MODULE = "typesafe_sdk"

#: The model every request pins. Recorded on every answer (``modelVersion``)
#: together with the model the API reports it actually served, so a decision
#: can always be traced to the model that made it. Overridable per process with
#: ``AUDIT_CORE_JEV_MODEL`` for a calibration run against a newer model.
JEV_MODEL = "jev-latest"

#: The per-request state cap, in characters of the canonical JSON sent.
#: jevscan measured per-file state working to about 30k tokens; at roughly four
#: characters a token that is 120k characters. Shared with
#: :mod:`audit_core.jev_state`, which applies it at assembly. (#3849, #3859)
STATE_CAP_CHARS = 120_000

#: The Choice option and Score level bounds the model accepts.
MAX_CHOICE_OPTIONS = 255
MIN_SCORE_LEVELS = 2
MAX_SCORE_LEVELS = 10

#: Below this confidence a Choice lands as ``unknown`` rather than as its most
#: probable label: "empty ≠ clean" applies to model answers too, and a coin
#: flip recorded as a label reads as a measurement. The per-consumer threshold
#: is set on the bench (§2.7); this is only the default. (§2.4)
DEFAULT_CHOICE_CONFIDENCE = 0.6

#: Concurrent requests for :meth:`JevSession.ask_many`. §2.6 measured 8 × 0.3s.
DEFAULT_CONCURRENCY = 8

DECISIONS_FILE = "jev-decisions.json"
CACHE_DIR = "jev-cache"

#: The decision-id shape. ``validate`` scans every artifact string for it, so it
#: must not collide with any other id scheme in the pipeline.
DECISION_ID_PREFIX = "JEV-"
DECISION_ID_RE_SRC = r"\bJEV-[0-9a-f]{12}\b"

PRIMITIVES = ("noul", "choice", "score")


# ── questions ───────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Noul:
    """A yes/no question: the answer is P(true)."""

    instructions: str
    true: str | None = None
    false: str | None = None

    def wire(self) -> dict:
        out: dict[str, Any] = {"type": "noul", "instructions": self.instructions}
        crit = {k: v for k, v in (("true", self.true), ("false", self.false)) if v is not None}
        if crit:
            out["criteria"] = crit
        return out


@dataclass(frozen=True, slots=True)
class Choice:
    """A classification over a closed vocabulary: label → description (or None)."""

    instructions: str
    options: tuple[tuple[str, str | None], ...]

    def __init__(self, instructions: str,
                 options: Mapping[str, str | None] | Sequence[str]) -> None:
        if isinstance(options, Mapping):
            pairs = tuple((str(k), None if v is None else str(v)) for k, v in options.items())
        else:
            pairs = tuple((str(k), None) for k in options)
        if not pairs:
            raise ValueError("a Choice needs at least one option")
        if len(pairs) > MAX_CHOICE_OPTIONS:
            raise ValueError(f"a Choice takes at most {MAX_CHOICE_OPTIONS} options, got {len(pairs)}")
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("Choice option labels must be distinct")
        object.__setattr__(self, "instructions", instructions)
        object.__setattr__(self, "options", pairs)

    @property
    def labels(self) -> list[str]:
        return [k for k, _ in self.options]

    def wire(self) -> dict:
        return {"type": "choice", "instructions": self.instructions,
                "criteria": {k: v for k, v in self.options}}


@dataclass(frozen=True, slots=True)
class Score:
    """An ordered grade: ``levels[0]`` is the lowest rung, ``levels[-1]`` the highest."""

    instructions: str
    levels: tuple[str, ...]

    def __init__(self, instructions: str, levels: Sequence[str]) -> None:
        lv = tuple(str(x) for x in levels)
        if not MIN_SCORE_LEVELS <= len(lv) <= MAX_SCORE_LEVELS:
            raise ValueError(
                f"a Score takes {MIN_SCORE_LEVELS} to {MAX_SCORE_LEVELS} levels, got {len(lv)}")
        object.__setattr__(self, "instructions", instructions)
        object.__setattr__(self, "levels", lv)

    def wire(self) -> dict:
        return {"type": "score", "instructions": self.instructions, "criteria": list(self.levels)}


Question = Noul | Choice | Score


def _primitive(q: Question) -> str:
    return "noul" if isinstance(q, Noul) else "choice" if isinstance(q, Choice) else "score"


# ── answers ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class JevAnswer:
    """One typed answer, with everything needed to put it on the record.

    ``value`` is the natural reading of the answer: P(true) for a Noul, the
    most probable label for a Choice, the expected level (0-based, may be
    fractional) for a Score.
    """

    name: str
    primitive: str
    value: float | str
    #: Noul: P(true). Choice: the probability of the chosen label. Score: None.
    probability: float | None
    #: Choice: label → probability. Score: level index (as str) → probability.
    probabilities: dict[str, float]
    confidence: float | None
    modelVersion: str
    stateDigest: str
    decisionId: str
    cached: bool = False

    # -- readings -------------------------------------------------------------

    def label(self, threshold: float = DEFAULT_CHOICE_CONFIDENCE,
              unknown: str = "unknown") -> str:
        """A Choice's label, or *unknown* when its confidence is below *threshold*.

        The three-state rule of §2.4: a low-confidence answer is recorded as
        ``unknown``, not as the more probable option.
        """
        if self.primitive != "choice":
            raise TypeError(f"label() is for a Choice answer, not a {self.primitive}")
        conf = self.confidence if self.confidence is not None else self.probability
        if conf is None or conf < threshold:
            return unknown
        return str(self.value)

    def holds(self, threshold: float = 0.5) -> bool:
        """A Noul read as a boolean at *threshold*. A ranking signal, not a verdict."""
        if self.primitive != "noul":
            raise TypeError(f"holds() is for a Noul answer, not a {self.primitive}")
        return float(self.value) >= threshold

    def level(self) -> int:
        """A Score's most probable level index (argmax of the distribution)."""
        if self.primitive != "score":
            raise TypeError(f"level() is for a Score answer, not a {self.primitive}")
        if self.probabilities:
            return int(max(self.probabilities.items(), key=lambda kv: (kv[1], -int(kv[0])))[0])
        return int(round(float(self.value)))

    def normalized(self) -> float:
        """A Score's expected level scaled to [0, 1] (0 = lowest rung)."""
        if self.primitive != "score":
            raise TypeError(f"normalized() is for a Score answer, not a {self.primitive}")
        top = max((int(k) for k in self.probabilities), default=0)
        return float(self.value) / top if top else 0.0

    def provenance(self) -> dict:
        """The fields a consumer stamps beside the value it filled."""
        out: dict[str, Any] = {"jevDecisionId": self.decisionId}
        if self.probability is not None:
            out["jevProbability"] = round(float(self.probability), 4)
        if self.confidence is not None:
            out["jevConfidence"] = round(float(self.confidence), 4)
        return out


@dataclass
class JevResult:  # mutable builder: filled by the session as answers arrive
    """What one :meth:`JevSession.ask` produced.

    ``answers`` is ``None`` when the call was skipped — no key, no SDK, a state
    over the cap, or a transport error — and ``skippedReason`` then says why in
    one strict-mode sentence the caller can record verbatim.
    """

    answers: dict[str, JevAnswer] | None = None
    skippedReason: str = ""
    stateDigest: str = ""
    cached: bool = False

    @property
    def ok(self) -> bool:
        return self.answers is not None

    def get(self, name: str) -> JevAnswer | None:
        return (self.answers or {}).get(name)


# ── transport ───────────────────────────────────────────────────────────────

#: ``(state, questions_wire, model) -> {"model": str, "answers": {name: raw}}``.
#: ``raw`` is the API's answer object: ``{"type": "noul", "noul": p}``,
#: ``{"type": "choice", "choice": label, "confidence": c, "probabilities": {...}}``
#: or ``{"type": "score", "score": s, "confidence": c, "probabilities": {...}}``.
Transport = Callable[[Any, dict, str], dict]

_OVERRIDE_LOCK = threading.Lock()
_TRANSPORT_OVERRIDE: Transport | None = None


def _sdk_available() -> bool:
    from importlib.util import find_spec

    try:
        return find_spec(SDK_MODULE) is not None
    except (ImportError, ValueError):
        return False


def _sdk_transport(state: Any, questions: dict, model: str) -> dict:
    """Send one request through ``typesafe_sdk``. Imported lazily: import-guarded."""
    from typesafe_sdk import TypeSafeClient  # type: ignore[import-not-found]

    with TypeSafeClient() as client:
        resp = client.system_one(state=state, questions=questions, model=model)
    return {
        "model": getattr(resp, "model", "") or model,
        "answers": {k: v.model_dump(mode="json") for k, v in resp.answers.items()},
    }


@contextlib.contextmanager
def override_transport(transport: Transport, *, api_key: str = "test-key") -> Iterator[None]:
    """Route every request in this block through *transport*. For tests.

    Also sets ``TYPESAFE_API_KEY`` for the block (when unset), because the key
    gate is part of what a consumer test should exercise.
    """
    global _TRANSPORT_OVERRIDE
    with _OVERRIDE_LOCK:
        prev = _TRANSPORT_OVERRIDE
        _TRANSPORT_OVERRIDE = transport
    had_key = API_KEY_ENV in os.environ
    if not had_key:
        os.environ[API_KEY_ENV] = api_key
    try:
        yield
    finally:
        with _OVERRIDE_LOCK:
            _TRANSPORT_OVERRIDE = prev
        if not had_key:
            os.environ.pop(API_KEY_ENV, None)


class StubTransport:
    """A deterministic stand-in for the API, for tests.

    *answer_fn* gets ``(name, wire_question, state)`` and returns the raw
    answer for that one question — or a bare value: a float for a Noul, a label
    for a Choice, a level index for a Score — which is expanded into the API's
    answer shape. ``calls`` records every request, so a test can assert that N
    questions over one state cost exactly one request.
    """

    def __init__(self, answer_fn: Callable[[str, dict, Any], Any] | None = None,
                 model: str = "jev-stub") -> None:
        self.answer_fn = answer_fn or (lambda name, q, state: None)
        self.model = model
        self.calls: list[dict] = []

    def __call__(self, state: Any, questions: dict, model: str) -> dict:
        self.calls.append({"state": state, "questions": questions, "model": model})
        answers = {}
        for name, q in questions.items():
            answers[name] = expand_raw_answer(q, self.answer_fn(name, q, state))
        return {"model": self.model, "answers": answers}


def expand_raw_answer(q: dict, raw: Any) -> dict:
    """Turn a bare stub value into the API's answer object for question *q*."""
    if isinstance(raw, dict) and raw.get("type") in PRIMITIVES:
        return raw
    kind = q.get("type")
    if kind == "noul":
        return {"type": "noul", "noul": 0.5 if raw is None else float(raw)}
    if kind == "choice":
        labels = list(q.get("criteria") or {})
        pick = labels[0] if raw is None or raw not in labels else raw
        rest = (1.0 - 0.9) / max(1, len(labels) - 1)
        probs = {lb: (0.9 if lb == pick else rest) for lb in labels}
        if len(labels) == 1:
            probs = {pick: 1.0}
        return {"type": "choice", "choice": pick, "confidence": probs[pick], "probabilities": probs}
    levels = list(q.get("criteria") or [])
    lvl = 0 if raw is None else max(0, min(len(levels) - 1, int(raw)))
    probs = {str(i): (0.9 if i == lvl else 0.1 / max(1, len(levels) - 1)) for i in range(len(levels))}
    return {"type": "score", "score": float(lvl), "confidence": 0.9,
            "legend": {str(i): lv for i, lv in enumerate(levels)}, "probabilities": probs}


# ── canonical form, digests, ids ────────────────────────────────────────────


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def request_digest(state: Any, questions: Sequence[tuple[str, dict]], model: str) -> str:
    """The cache key and ``stateDigest``: over (state, ordered questions, model)."""
    payload = {"state": state, "questions": [[n, q] for n, q in questions], "model": model}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def decision_id(digest: str, name: str) -> str:
    """Stable per (request, question).

    Not per consumer: a shared answer — the p0 in-scope Noul that p1 and p3
    also read — is ONE decision with several consumers, which is how the
    issues state it ("one decision id, three consumers"). A second consumer
    re-asking the identical request hits the cache and gets the same id; the
    record accumulates it under ``consumers``. Re-running a phase upserts.
    """
    h = hashlib.sha256(f"{digest}\x00{name}".encode("utf-8")).hexdigest()
    return f"{DECISION_ID_PREFIX}{h[:12]}"


def model_name() -> str:
    return os.environ.get("AUDIT_CORE_JEV_MODEL", "").strip() or JEV_MODEL


# ── skip reasons (strict mode: someone reads these to decide what ran) ──────

SKIP_NO_KEY = (
    "Jev did not run. TYPESAFE_API_KEY is not set. "
    "The model sends target source to a third party, so it stays off until the key is set."
)
SKIP_NO_SDK = (
    "Jev did not run. The typesafe-sdk package is not installed. "
    "Install it with: pip install audit-core[jev]."
)


def _skip_over_cap(size: int) -> str:
    return (
        f"Jev did not run for this item. The state is {size} characters and the "
        f"cap is {STATE_CAP_CHARS}. The state was not truncated and not sent."
    )


def _skip_error(exc: BaseException) -> str:
    return (
        f"Jev did not run for this item. The request failed with {type(exc).__name__}. "
        f"The heuristic value stands."
    )


def availability() -> tuple[bool, str]:
    """(usable, skippedReason). Usable means a request would be attempted."""
    if not os.environ.get(API_KEY_ENV):
        return False, SKIP_NO_KEY
    if _TRANSPORT_OVERRIDE is None and not _sdk_available():
        return False, SKIP_NO_SDK
    return True, ""


def enabled() -> bool:
    return availability()[0]


# ── parsing ─────────────────────────────────────────────────────────────────


def _parse(name: str, q: Question, raw: dict, *, model_version: str, digest: str,
           consumer: str, cached: bool) -> JevAnswer:
    prim = _primitive(q)
    did = decision_id(digest, name)
    if prim == "noul":
        p = float(raw.get("noul", 0.5))
        return JevAnswer(name, prim, p, p, {}, None, model_version, digest, did, cached)
    probs = {str(k): float(v) for k, v in (raw.get("probabilities") or {}).items()}
    conf = raw.get("confidence")
    conf_f = None if conf is None else float(conf)
    if prim == "choice":
        label = str(raw.get("choice", ""))
        if not label and probs:
            label = max(probs, key=lambda k: probs[k])
        return JevAnswer(name, prim, label, probs.get(label), probs, conf_f,
                         model_version, digest, did, cached)
    score = float(raw.get("score", 0.0))
    return JevAnswer(name, prim, score, None, probs, conf_f, model_version, digest, did, cached)


# ── the session ─────────────────────────────────────────────────────────────


class JevSession:
    """One phase's handle on the model: cache, decision record, skip reason.

    ``output_dir`` may be ``None`` (a pure unit test, a dry run): answers are
    then neither cached nor recorded, and :meth:`ask` still works. ``phase``
    and ``consumer`` defaults are stamped onto every decision.
    """

    def __init__(self, output_dir: Path | str | None = None, *, phase: str = "",
                 transport: Transport | None = None) -> None:
        self.output_dir = Path(output_dir) if output_dir is not None else None
        self.phase = phase
        self._transport = transport
        self._decisions: list[dict] = []
        self._lock = threading.Lock()

    # -- gating ---------------------------------------------------------------

    @property
    def enabled(self) -> bool:
        return self.skippedReason == ""

    @property
    def skippedReason(self) -> str:
        if self._transport is not None:
            return "" if os.environ.get(API_KEY_ENV) else SKIP_NO_KEY
        return availability()[1]

    def _send(self) -> Transport:
        return self._transport or _TRANSPORT_OVERRIDE or _sdk_transport

    # -- cache ----------------------------------------------------------------

    def _cache_path(self, digest: str) -> Path | None:
        if self.output_dir is None:
            return None
        return self.output_dir / CACHE_DIR / f"{digest}.json"

    def _cache_get(self, digest: str) -> dict | None:
        p = self._cache_path(digest)
        if p is None or not p.is_file():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and isinstance(data.get("answers"), dict) else None

    def _cache_put(self, digest: str, response: dict) -> None:
        p = self._cache_path(digest)
        if p is None:
            return
        from audit_core.artifact_io import atomic_write_text
        from audit_core.filelock import artifact_lock

        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            with artifact_lock(p):
                atomic_write_text(p, json.dumps(response, indent=1, sort_keys=True))
        except OSError:
            pass  # a cache that cannot be written is a cache miss next time, not an error

    # -- asking ---------------------------------------------------------------

    def ask(self, state: Any, questions: Mapping[str, Question], *,
            consumer: str = "", consumers: Mapping[str, str] | None = None) -> JevResult:
        """Ask every question in *questions* about *state*, in one request.

        *consumer* names the artifact field the answers feed (e.g.
        ``p3_automated_triage/triage.json#suspicious[3].llmReasoning``);
        *consumers* overrides it per question. Never raises: every failure is a
        ``JevResult`` with ``answers=None`` and a ``skippedReason``.
        """
        if not questions:
            return JevResult(None, "Jev did not run for this item. No questions were asked.")
        reason = self.skippedReason
        if reason:
            return JevResult(None, reason)
        from audit_core.redact import redact_obj

        safe_state = redact_obj(state)
        if isinstance(safe_state, str):
            safe_state = str(safe_state)  # drop the Redacted marker type for JSON
        size = len(_canonical(safe_state))
        if size > STATE_CAP_CHARS:
            return JevResult(None, _skip_over_cap(size))
        ordered = [(str(n), q.wire()) for n, q in questions.items()]
        model = model_name()
        digest = request_digest(safe_state, ordered, model)
        response = self._cache_get(digest)
        cached = response is not None
        if response is None:
            try:
                response = self._send()(safe_state, dict(ordered), model)
            except Exception as exc:  # noqa: BLE001 - every transport failure degrades
                return JevResult(None, _skip_error(exc), digest)
            if not isinstance(response, dict) or not isinstance(response.get("answers"), dict):
                return JevResult(None, _skip_error(ValueError("malformed response")), digest)
            self._cache_put(digest, response)
        served = str(response.get("model") or "")
        version = model if not served or served == model else f"{model} ({served})"
        answers: dict[str, JevAnswer] = {}
        for name, q in questions.items():
            raw = response["answers"].get(str(name))
            if not isinstance(raw, dict):
                continue  # a question the API did not answer stays unanswered
            cons = (consumers or {}).get(name, consumer)
            ans = _parse(str(name), q, raw, model_version=version, digest=digest,
                         consumer=cons, cached=cached)
            answers[str(name)] = ans
            self._note(ans, q, cons)
        return JevResult(answers, "", digest, cached)

    def ask_many(self, items: Sequence[tuple[Any, Mapping[str, Question]]], *,
                 consumers: Sequence[str | Mapping[str, str]] | None = None,
                 concurrency: int = DEFAULT_CONCURRENCY) -> list[JevResult]:
        """:meth:`ask` over many states concurrently, results in input order."""
        if not items:
            return []
        if not self.enabled:
            return [JevResult(None, self.skippedReason) for _ in items]

        def one(i: int) -> JevResult:
            cons = (consumers or [""] * len(items))[i]
            state, qs = items[i]
            if isinstance(cons, Mapping):
                return self.ask(state, qs, consumers=cons)
            return self.ask(state, qs, consumer=cons)

        with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
            return list(pool.map(one, range(len(items))))

    # -- the record -----------------------------------------------------------

    def _note(self, ans: JevAnswer, q: Question, consumer: str) -> None:
        rec = {
            "id": ans.decisionId,
            "question": q.instructions,
            "name": ans.name,
            "primitive": ans.primitive,
            "options": q.labels if isinstance(q, Choice) else [],
            "levels": list(q.levels) if isinstance(q, Score) else [],
            "answer": str(ans.value) if ans.primitive == "choice" else ans.value,
            "probability": ans.probability,
            "probabilities": dict(ans.probabilities) if ans.primitive == "choice" else {},
            "distribution": dict(ans.probabilities) if ans.primitive == "score" else {},
            "confidence": ans.confidence,
            "modelVersion": ans.modelVersion,
            "stateDigest": ans.stateDigest,
            "consumer": consumer,
            "consumers": [consumer] if consumer else [],
            "phase": self.phase,
            "cached": ans.cached,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        with self._lock:
            self._decisions.append(rec)

    def set_consumer(self, decision: JevAnswer | str, consumer: str) -> None:
        """Name the field an answer fed, once the consumer knows it."""
        did = decision.decisionId if isinstance(decision, JevAnswer) else str(decision)
        with self._lock:
            for rec in self._decisions:
                if rec["id"] == did:
                    if not rec["consumer"]:
                        rec["consumer"] = consumer
                    if consumer and consumer not in rec["consumers"]:
                        rec["consumers"].append(consumer)

    @property
    def decisions(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._decisions]

    def flush(self) -> int:
        """Write the session's decisions to ``jev-decisions.json``. Returns count."""
        with self._lock:
            pending, self._decisions = self._decisions, []
        if not pending or self.output_dir is None:
            return 0
        record_decisions(self.output_dir, pending)
        return len(pending)

    def __enter__(self) -> JevSession:
        return self

    def __exit__(self, *exc: object) -> None:
        self.flush()


def session(output_dir: Path | str | None = None, *, phase: str = "",
            transport: Transport | None = None) -> JevSession:
    return JevSession(output_dir, phase=phase, transport=transport)


# ── jev-decisions.json ──────────────────────────────────────────────────────


def decisions_path(output_dir: Path | str) -> Path:
    return Path(output_dir) / DECISIONS_FILE


def load_decisions(output_dir: Path | str | None) -> list[dict]:
    """Every decision record on disk, or ``[]``. Never raises."""
    if output_dir is None:
        return []
    try:
        data = json.loads(decisions_path(output_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    rows = data.get("decisions") if isinstance(data, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def record_decisions(output_dir: Path | str, records: Sequence[dict]) -> Path:
    """Upsert *records* (by ``id``) into ``jev-decisions.json`` and render the .md.

    Append-safe across phases within one run: the read-modify-write is under
    the artifact lock, so two phases flushing at once both land. (#3855)
    """
    from audit_core.artifact_io import atomic_write_text
    from audit_core.filelock import artifact_lock

    out = decisions_path(output_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    with artifact_lock(out):
        existing = load_decisions(output_dir)
        index = {str(r.get("id")): i for i, r in enumerate(existing)}
        for rec in records:
            rid = str(rec.get("id"))
            if rid in index:
                prev = existing[index[rid]]
                merged = {**prev, **rec}
                # The first consumer stays `consumer`; every consumer, across
                # phases, accumulates in `consumers`. A re-ask that named none
                # erases nothing.
                merged["consumer"] = prev.get("consumer") or rec.get("consumer") or ""
                seen = [c for c in (prev.get("consumers") or []) if c]
                for c in [*(rec.get("consumers") or []), rec.get("consumer") or ""]:
                    if c and c not in seen:
                        seen.append(c)
                merged["consumers"] = seen
                merged["phase"] = prev.get("phase") or rec.get("phase") or ""
                existing[index[rid]] = merged
            else:
                index[rid] = len(existing)
                existing.append(dict(rec))
        doc = {"decisions": existing}
        atomic_write_text(out, json.dumps(doc, indent=2) + "\n")
        atomic_write_text(out.with_suffix(".md"), render_decisions_md(existing))
    return out


def render_decisions_md(rows: Sequence[dict]) -> str:
    lines = [
        "# Jev decisions",
        "",
        f"{len(rows)} typed-model answer(s). Each is a ranking signal, not a verdict.",
        "",
        "| id | phase | primitive | answer | p / conf | consumer |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        p = r.get("probability")
        c = r.get("confidence")
        pc = " / ".join(f"{x:.2f}" for x in (p, c) if isinstance(x, (int, float))) or "-"
        ans = r.get("answer")
        ans_s = f"{ans:.2f}" if isinstance(ans, float) else str(ans)
        lines.append(
            f"| {r.get('id', '')} | {r.get('phase', '')} | {r.get('primitive', '')} | "
            f"{ans_s} | {pc} | {r.get('consumer', '') or '-'} |")
    return "\n".join(lines) + "\n"


def coverage_note(output_dir: Path | str | None) -> str:
    """The Phase 8 ``coverageLimitations`` sentence, or ``""``. (#3869)

    Describes usage only. It never states or changes a verdict.
    """
    rows = load_decisions(output_dir)
    if not rows:
        return ""
    versions = sorted({str(r.get("modelVersion") or "") for r in rows} - {""})
    ver = f" ({', '.join(versions)})" if versions else ""
    return (
        f"This audit used the Jev typed-decision model{ver} for {len(rows)} "
        f"decision(s), and sent redacted target source to TypeSafe to get them. "
        f"Each answer is a ranking signal, not a verdict. See jev-decisions.json"
    )


def validation_issues(output_dir: Path | str, *, env: Mapping[str, str] | None = None
                      ) -> list[tuple[str, str, str, str]]:
    """(severity, artefact, path, message) for the ``validate`` Jev check. (#3874)"""
    import re

    env = os.environ if env is None else env
    root = Path(output_dir)
    rows = load_decisions(root)
    known = {str(r.get("id")) for r in rows}
    out: list[tuple[str, str, str, str]] = []
    id_re = re.compile(DECISION_ID_RE_SRC)

    def walk(obj: Any, path: str, rel: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, f"{path}.{k}" if path else str(k), rel)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]", rel)
        elif isinstance(obj, str):
            for did in id_re.findall(obj):
                if did not in known:
                    out.append(("error", rel, path,
                                f"carries Jev decision id {did}, which has no record in "
                                f"{DECISIONS_FILE}"))

    if root.is_dir():
        for p in sorted(root.rglob("*.json")):
            rel = p.relative_to(root).as_posix()
            if rel == DECISIONS_FILE or rel.startswith(f"{CACHE_DIR}/"):
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            walk(data, "", rel)
    for i, r in enumerate(rows):
        if not str(r.get("consumer") or "").strip():
            out.append(("warning", DECISIONS_FILE, f"decisions[{i}]",
                        f"decision {r.get('id', '?')} has no consumer, so no artifact "
                        f"field used this answer"))
    if env.get(API_KEY_ENV) and not rows:
        out.append(("warning", DECISIONS_FILE, "",
                    "TYPESAFE_API_KEY is set but this run recorded no Jev decisions. "
                    "The model was available and no phase used it"))
    return out


# ── consumer helpers ────────────────────────────────────────────────────────


def fill_blank(current: Any, answer: JevAnswer | None, value: Any) -> tuple[Any, bool]:
    """(value to store, filled?). Never clobbers a non-blank *current*. (§2.3)"""
    if answer is None or current not in (None, "", [], {}):
        return current, False
    return value, True


def is_decision_id(s: object) -> bool:
    import re

    return isinstance(s, str) and re.fullmatch(DECISION_ID_RE_SRC.replace(r"\b", ""), s) is not None


__all__ = [
    "API_KEY_ENV", "Choice", "DEFAULT_CHOICE_CONFIDENCE", "JEV_MODEL", "JevAnswer",
    "JevResult", "JevSession", "Noul", "STATE_CAP_CHARS", "Score", "StubTransport",
    "availability", "coverage_note", "enabled", "fill_blank", "load_decisions",
    "override_transport", "record_decisions", "session", "validation_issues",
]

