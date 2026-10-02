"""Shared stub transport and fixtures for the Phase 1 Jev consumer tests (#3713).

No test talks to TypeSafe. The keyed path installs a stub transport that
answers each question from a rule table; the keyless path installs a transport
that fails the test if it is ever called, and checks the artifact carries no
``jev`` key and the heuristic values it carried before.

No test here validates a stage by an expected finding appearing: each checks
where a typed answer lands, that the heuristic value is kept beside it, and that
a low-confidence answer changes nothing.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_core import jev, jev_state

# ── the stub transport ──────────────────────────────────────────────────────

Rule = Callable[[str, dict, object], object]


def _noul(p: float) -> dict:
    return {"type": "noul", "noul": p}


def _choice(label: str, conf: float, labels: list[str]) -> dict:
    rest = (1 - conf) / max(1, len(labels) - 1)
    return {"type": "choice", "choice": label, "confidence": conf,
            "probabilities": {k: (conf if k == label else rest) for k in labels}}


def _score(level: int, n: int) -> dict:
    probs = {str(i): (0.8 if i == level else 0.2 / max(1, n - 1)) for i in range(n)}
    return {"type": "score", "score": float(level), "confidence": 0.8,
            "probabilities": probs}


class Stub:
    """Answers every question; *rule* overrides by returning a value.

    A rule returns a float (Noul probability), a ``(label, confidence)`` pair
    (Choice), an int (Score level) or ``None`` for the default, which is an
    uninformative answer: Noul 0.5, Choice at 0.3 confidence, Score mid-level.
    """

    def __init__(self, rule: Rule | None = None) -> None:
        self.rule = rule or (lambda name, q, state: None)
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        answers = {}
        for name, q in questions.items():
            v = self.rule(name, q, state)
            if q["type"] == "noul":
                answers[name] = _noul(0.5 if v is None else float(v))
            elif q["type"] == "choice":
                labels = list(q["criteria"])
                label, conf = v if v is not None else (labels[0], 0.3)
                answers[name] = _choice(label, conf, labels)
            else:
                n = len(q["criteria"])
                answers[name] = _score(n // 2 if v is None else int(v), n)
        return {"model": "jev-test-p1", "answers": answers}


@pytest.fixture(autouse=True)
def _clean():
    jev_state.reset_memo()
    jev.set_transport(None)
    yield
    jev.set_transport(None)
    jev_state.reset_memo()


@pytest.fixture
def keyless(monkeypatch):
    """No key, and a transport that fails the test if anything asks."""
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):  # pragma: no cover - the assertion is that it never runs
        raise AssertionError("the transport must not be called without a key")

    jev.set_transport(boom)


def keyed(monkeypatch, rule: Rule | None = None) -> Stub:
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    stub = Stub(rule)
    jev.set_transport(stub)
    return stub


def _has_jev(obj) -> bool:
    if isinstance(obj, dict):
        return "jev" in obj or any(_has_jev(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_jev(v) for v in obj)
    return False


def _decision_ids(out: Path) -> set[str]:
    data = json.loads((out / jev.DECISIONS_FILE).read_text())
    return {d["id"] for d in data["decisions"]}


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


def _p1(tmp_path: Path) -> Path:
    out = tmp_path / "out" / "p1_fingerprinting"
    out.mkdir(parents=True)
    return out


