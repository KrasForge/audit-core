"""Phase 1 consumers of the typed-decision model (#3713, rows 1.1 to 1.16).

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


# ── 1.1 source / test / dependency per file (#3801) ─────────────────────────

_UNDER_TEST = {
    "test/Core.sol": "pragma solidity ^0.8.0;\ncontract Core { uint x; "
                     "function set(uint v) external { x = v; } }\n",
    "test/Core.t.sol": "pragma solidity ^0.8.0;\ncontract CoreTest { "
                       "function testSet() public {} }\n",
    "test/Mock.sol": "pragma solidity ^0.8.0;\ncontract Mock { }\n",
}


def _in_scope_rule(yes: set[str], unsure: set[str] = frozenset()):
    def rule(name, q, state):
        if name != "inScope":
            return None
        f = state["file"]
        return 0.95 if f in yes else 0.5 if f in unsure else 0.05
    return rule


def test_1_1_keyless_is_unchanged(tmp_path, keyless):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _UNDER_TEST)
    fp = run_surface_scan(repo, {}, {}, output_dir=_p1(tmp_path), skip_tools=True).to_dict()
    assert not _has_jev(fp)
    assert fp["scope"]["sourceContracts"] == 0  # today's path guess, unchanged
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def test_1_1_audited_code_under_test_is_source(tmp_path, monkeypatch):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _UNDER_TEST)
    keyed(monkeypatch, _in_scope_rule({"test/Core.sol"}, {"test/Mock.sol"}))
    out = _p1(tmp_path)
    fp = run_surface_scan(repo, {}, {}, output_dir=out, skip_tools=True).to_dict()
    # The #3499 shape: the contract under test/ is no longer an empty fingerprint.
    assert fp["scope"]["contracts"] == ["test/Core.sol"]
    rec = fp["jev"]["scope"]
    assert rec["test/Core.sol"]["heuristicValue"] == "test"
    assert rec["test/Core.sol"]["decisionId"] in _decision_ids(tmp_path / "out")
    # A no leaves the path class standing; an unsure answer is a recorded
    # limitation, never a silent drop.
    assert "test/Core.t.sol" not in fp["scope"]["contracts"]
    assert "test/Mock.sol" in fp["coverageLimitation"]
    assert "test/Core.t.sol" not in fp["coverageLimitation"]


def test_1_1_scope_json_entries_are_never_reclassified(tmp_path, monkeypatch):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _UNDER_TEST)
    stub = keyed(monkeypatch, _in_scope_rule({"test/Core.sol"}))
    fp = run_surface_scan(repo, {"outOfScope": ["test/Core.sol"]}, {},
                          output_dir=_p1(tmp_path), skip_tools=True).to_dict()
    assert fp["scope"]["contracts"] == []
    assert all(c[0].get("file") != "test/Core.sol" for c in stub.calls)


def test_1_1_p0_and_p1_share_one_decision_id(tmp_path, monkeypatch):
    from audit_core import jev_questions
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _UNDER_TEST)
    stub = keyed(monkeypatch, _in_scope_rule({"test/Core.sol"}))
    out = _p1(tmp_path)
    p0 = jev_questions.ask_file_facts(repo, ["test/Core.sol"],
                                      output_dir=tmp_path / "out" / "p0_scoping", phase="p0")
    n = len(stub.calls)
    fp = run_surface_scan(repo, {}, {}, output_dir=out, skip_tools=True).to_dict()
    assert fp["jev"]["scope"]["test/Core.sol"]["decisionId"] == \
        p0["test/Core.sol"].get("inScope").decisionId
    # The second phase's question about the same file was served from the cache.
    assert all(c[0].get("file") != "test/Core.sol" for c in stub.calls[n:])


# ── 1.2 protocol category (#3806) ───────────────────────────────────────────

_GOV_SHAPED_BRIDGE = {
    "src/Bridge.sol": (
        "pragma solidity ^0.8.0;\n"
        "// a quorum of validators must vote to execute a batch\n"
        "contract Bridge {\n"
        "  uint256 public quorum;\n"
        "  function propose(bytes32 h) external {}\n"
        "  function castVote(uint256 id) external {}\n"
        "  function submitBatch(bytes calldata b) external {}\n"
        "}\n"),
}


def _profile(tmp_path: Path, protocol_type: str) -> None:
    p0 = tmp_path / "out" / "p0_scoping"
    p0.mkdir(parents=True, exist_ok=True)
    (p0 / "target-profile.json").write_text(json.dumps({"protocolType": protocol_type}))


def _bucket_rule(probs: dict[str, float]):
    def rule(name, q, state):
        if name.startswith("bucket."):
            return probs.get(name[len("bucket."):], 0.05)
        return None
    return rule


def test_1_2_keyless_is_unchanged(tmp_path, keyless):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _GOV_SHAPED_BRIDGE)
    _profile(tmp_path, "bridge")
    fp = run_surface_scan(repo, {}, {}, output_dir=_p1(tmp_path), skip_tools=True).to_dict()
    assert fp["category"] == "governance-timelock"
    assert "bridge" in fp["categoryDisagreement"]
    assert not _has_jev(fp)


def test_1_2_confident_bucket_resolves_the_disagreement(tmp_path, monkeypatch):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _GOV_SHAPED_BRIDGE)
    _profile(tmp_path, "bridge")
    stub = keyed(monkeypatch, _bucket_rule({"bridge-messaging": 0.93}))
    fp = run_surface_scan(repo, {}, {}, output_dir=_p1(tmp_path), skip_tools=True).to_dict()
    assert fp["category"] == "bridge-messaging"
    assert fp["categoryDisagreement"] == ""
    rec = fp["jev"]["categoryDisagreement"]
    assert rec["resolvedTo"] == "phase0" and rec["probability"] >= 0.7
    assert rec["decisionId"] in _decision_ids(tmp_path / "out")
    assert fp["jev"]["category"]["heuristicValue"] == "governance-timelock"
    # The state the buckets are asked about carries no comment text. (#3311)
    sent = [c[0] for c in stub.calls if any(k.startswith("bucket.") for k in c[1])]
    assert sent and "quorum of validators" not in json.dumps(sent)


def test_1_2_unsure_answer_keeps_both_values(tmp_path, monkeypatch):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _write(tmp_path / "repo", _GOV_SHAPED_BRIDGE)
    _profile(tmp_path, "bridge")
    keyed(monkeypatch, _bucket_rule({"bridge-messaging": 0.55, "governance-timelock": 0.5}))
    fp = run_surface_scan(repo, {}, {}, output_dir=_p1(tmp_path), skip_tools=True).to_dict()
    # Unsure on both: the keyword verdict stands and the disagreement is kept.
    assert fp["category"] == "governance-timelock"
    assert "bridge" in fp["categoryDisagreement"]
    rec = fp["jev"]["categoryDisagreement"]
    assert rec["resolvedTo"] == "unresolved"
    assert rec["phase0"] == "bridge" and rec["phase1"] == "governance-timelock"
