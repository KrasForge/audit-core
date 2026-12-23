"""Shared stub transport and fixtures for the Phase 2 typed-decision tests (#3714)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_core import jev, jev_questions, jev_state

# ── the stub transport ─────────────────────────────────────────────────────

Rule = Callable[[str, dict, object], object]


def _answer(q: dict, value: object) -> dict:
    if q["type"] == "noul":
        return {"type": "noul", "noul": float(0.5 if value is None else value)}
    if q["type"] == "choice":
        labels = list(q["criteria"])
        label, conf = (labels[0], 0.5) if value is None else value
        rest = (1 - conf) / max(1, len(labels) - 1)
        return {"type": "choice", "choice": label, "confidence": conf,
                "probabilities": {lab: (conf if lab == label else rest) for lab in labels}}
    n = len(q["criteria"])
    v = float(0 if value is None else value)
    lvl = max(0, min(n - 1, round(v)))
    return {"type": "score", "score": v, "confidence": 0.8,
            "probabilities": {str(i): (0.8 if i == lvl else 0.2 / max(1, n - 1))
                              for i in range(n)}}


class Fake:
    """Answers each question by ``rule(name, wire_question, state)``; ``None``
    means the undecided default (Noul 0.5, Choice at 0.5 confidence, Score 0)."""

    def __init__(self, rule: Rule | None = None) -> None:
        self.rule = rule or (lambda n, q, s: None)
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions))
        return {"model": "jev-test-1",
                "answers": {n: _answer(q, self.rule(n, q, state)) for n, q in questions.items()}}


def _boom(*a, **k):
    raise AssertionError("the transport must not be called without a key")


@pytest.fixture(autouse=True)
def _clean():
    jev_state.reset_memo()
    jev_questions.reset_index()
    jev._memo.clear()
    yield
    jev.set_transport(None)
    jev_state.reset_memo()
    jev_questions.reset_index()
    jev._memo.clear()


@pytest.fixture
def keyless(monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    jev.set_transport(_boom)


@pytest.fixture
def keyed(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")

    def install(rule: Rule | None = None) -> Fake:
        fake = Fake(rule)
        jev.set_transport(fake)
        return fake

    return install


def _ids_resolve(artifact: dict, root: Path) -> list[str]:
    ids = [i for _, i in jev.decision_ids_in(artifact)]
    known = {d["id"] for d in jev.load_decisions(root)["decisions"]}
    assert ids, "expected at least one decision id"
    assert set(ids) <= known
    return ids


def _state_text(state: object) -> str:
    return state if isinstance(state, str) else json.dumps(state)


def write_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    """A repo with *files* under ``src/``."""
    repo = tmp_path / "repo"
    for name, text in files.items():
        p = repo / "src" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return repo
