"""Phase 0 typed-decision consumers (#3712): rows 0.1 to 0.15.

No test talks to TypeSafe. The keyless path runs with a transport that fails
the test if it is ever called; the keyed path runs with a stub transport whose
answers a test sets per question, from the state it is shown. No test checks
for a finding appearing: each checks where an answer lands, that the heuristic
value stays beside it, and that the decision id resolves.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_core import jev, jev_state
from audit_core.validate import _check_jev_decisions

# ── stub transport ─────────────────────────────────────────────────────────

#: ``policy(state, name, wire_question) -> raw answer value`` where the value is
#: a float (Noul probability), a ``(label, confidence)`` pair (Choice) or a
#: ``(level, confidence)`` pair (Score). ``None`` leaves the question unanswered.
Policy = Callable[[object, str, dict], object]


def _raw(policy: Policy, state, wire: dict) -> dict:
    answers = {}
    for name, q in wire.items():
        v = policy(state, name, q)
        if v is None:
            continue
        if q["type"] == "noul":
            answers[name] = {"type": "noul", "noul": float(v)}
        elif q["type"] == "choice":
            label, conf = v
            labels = list(q["criteria"])
            rest = (1 - conf) / max(1, len(labels) - 1)
            probs = {lab: (conf if lab == label else rest) for lab in labels}
            answers[name] = {"type": "choice", "choice": label,
                             "confidence": conf, "probabilities": probs}
        else:
            level, conf = v
            n = len(q["criteria"])
            rest = (1 - conf) / max(1, n - 1)
            probs = {str(i): (conf if i == level else rest) for i in range(n)}
            answers[name] = {"type": "score", "score": float(level),
                             "confidence": conf, "probabilities": probs}
    return {"model": "jev-test-1", "answers": answers}


class Stub:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.policy: Policy = lambda s, n, q: None

    def __call__(self, state, wire, model):
        self.calls.append((state, wire, model))
        return _raw(self.policy, state, wire)


@pytest.fixture
def stub(monkeypatch):
    s = Stub()
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    jev.set_transport(s)
    yield s
    jev.set_transport(None)


@pytest.fixture
def keyless(monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("the transport must not be called without a key")

    jev.set_transport(boom)
    yield
    jev.set_transport(None)


@pytest.fixture(autouse=True)
def _memo():
    jev_state.reset_memo()
    yield
    jev_state.reset_memo()


def text_of(state) -> str:
    return state if isinstance(state, str) else json.dumps(state, sort_keys=True)


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


def assert_ids_resolve(out_root: Path) -> None:
    errors = [i for i in _check_jev_decisions(out_root) if i.severity == "error"]
    assert errors == [], errors


def all_jev_ids(obj) -> list[str]:
    return [did for _, did in jev.decision_ids_in(obj)]


# ── 0.1 / 0.2 scope recon ──────────────────────────────────────────────────

SCOPE_REPO = {
    "foundry.toml": "[profile.default]\nsrc = 'src'\n",
    "src/Vault.sol": "pragma solidity ^0.8.0;\n// UUPSUpgradeable is not used here\n"
                     "contract Vault { function deposit() external {} }\n",
    "src/Factory.sol": "pragma solidity ^0.8.0;\nimport {Clones} from './Clones.sol';\n"
                       "contract Factory { function make(address i) external returns (address) "
                       "{ return Clones.clone(i); } }\n",
    "src/test/Core.sol": "pragma solidity ^0.8.0;\ncontract Core { function run() external {} }\n",
    "src/Helper.sol": "pragma solidity ^0.8.0;\nimport 'forge-std/Test.sol';\n"
                      "contract Helper is Test { function setUp() public {} }\n",
}


def _scope_policy(state, name, q):
    t = text_of(state)
    if name == "inScope":
        if "src/test/Core.sol" in t:
            return 0.95          # audited source under test/: move in
        if "src/Helper.sol" in t:
            return 0.05          # a forge test helper under src/: move out
        return 0.9
    if q["type"] == "noul":     # upgrade families
        if name == "MinimalProxy" and "Clones.clone" in t:
            return 0.95
        return 0.02
    return None


def test_scope_recon_keyless_is_unchanged(tmp_path, keyless):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = write(tmp_path / "r", SCOPE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    assert "jev" not in d
    assert d["inScope"] == ["src/Factory.sol", "src/Helper.sol", "src/Vault.sol"]
    assert "src/test/Core.sol" in d["outOfScope"]
    # The regex reads a comment as UUPS; that is the weakness 0.1 targets.
    assert (d["upgradeModel"], d["upgradeSurface"]) == ("UUPS, MinimalProxy", "detected")
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_scope_recon_keyed_moves_files_and_keeps_heuristic(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _scope_policy
    repo = write(tmp_path / "r", SCOPE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    assert "src/test/Core.sol" in d["inScope"]
    assert "src/Helper.sol" not in d["inScope"] and "src/Helper.sol" in d["outOfScope"]
    files = d["jev"]["inScope"]["files"]
    assert files["src/test/Core.sol"]["heuristicValue"] == "out-of-scope"
    assert files["src/Helper.sol"]["heuristicValue"] == "in-scope"
    assert d["jev"]["inScope"]["movedIn"] == ["src/test/Core.sol"]
    # 0.1: the answer replaces the regex claim, the regex claim is kept.
    assert d["upgradeModel"] == "MinimalProxy"
    assert d["upgradeSurface"] == "detected"
    assert d["jev"]["upgradeSurface"]["heuristicValue"] == {
        "upgradeModel": "UUPS, MinimalProxy", "upgradeSurface": "detected"}
    assert_ids_resolve(out.parent)


def test_scope_in_scope_answer_is_readable_by_later_phases(tmp_path, stub):
    from audit_core.jev_questions import in_scope_record
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _scope_policy
    repo = write(tmp_path / "r", SCOPE_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    rec = in_scope_record(d, "src/test/Core.sol")
    assert rec and rec["decisionId"].startswith("JEV-") and rec["state"] == "yes"


def test_low_confidence_file_answer_stays_put_and_is_noted(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = lambda s, n, q: 0.5 if n == "inScope" else 0.02
    repo = write(tmp_path / "r", SCOPE_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    assert d["inScope"] == ["src/Factory.sol", "src/Helper.sol", "src/Vault.sol"]
    assert "could not place" in d["notes"]
    assert set(d["jev"]["inScope"]["unresolved"]) >= {"src/test/Core.sol"}


def test_upgrade_claim_unknown_when_unsure(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = lambda s, n, q: 0.9 if n == "inScope" else 0.5
    repo = write(tmp_path / "r", SCOPE_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    assert (d["upgradeModel"], d["upgradeSurface"]) == ("", "unknown")
    assert d["jev"]["upgradeSurface"]["heuristicValue"]["upgradeModel"] == "UUPS, MinimalProxy"


def test_upgrade_claim_none_found_only_when_every_family_is_no():
    from audit_core.phases.p0_scoping.scope_recon import (
        resolve_upgrade_states,
        upgrade_claim_from_states,
    )

    fams = ["UUPS", "Diamond"]
    no = {"a.sol": {"UUPS": "no", "Diamond": "no"}}
    assert upgrade_claim_from_states(resolve_upgrade_states(no, fams),
                                     initializer=False, complete=True) == ("", "none-found")
    # A file that was not answered means the claim cannot be none-found.
    assert upgrade_claim_from_states(resolve_upgrade_states(no, fams),
                                     initializer=False, complete=False) == ("", "unknown")


def test_upgrade_claim_is_order_independent_for_diamond_plus_uups():
    """#3001: a Diamond facet and a UUPS satellite, in either walk order."""
    from audit_core.phases.p0_scoping.scope_recon import (
        resolve_upgrade_states,
        upgrade_claim_from_states,
    )

    fams = ["UUPS", "Diamond"]
    a = {"facet.sol": {"UUPS": "no", "Diamond": "yes"},
         "sat.sol": {"UUPS": "yes", "Diamond": "no"}}
    b = dict(reversed(list(a.items())))
    ra = upgrade_claim_from_states(resolve_upgrade_states(a, fams),
                                   initializer=True, complete=True)
    rb = upgrade_claim_from_states(resolve_upgrade_states(b, fams),
                                   initializer=True, complete=True)
    assert ra == rb == ("UUPS, Diamond, InitializerBased", "detected")


def test_scope_recon_keyed_is_byte_identical_across_runs(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _scope_policy
    repo = write(tmp_path / "r", SCOPE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    one = json.dumps(run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict())
    two = json.dumps(run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict())
    assert one == two
