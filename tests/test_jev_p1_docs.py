"""Phase 1 consumers of the typed-decision model (#3713): docs, forks, surface.

Rows 1.12 (spec drift per claim), 1.13 (fork-delta hunk class and risk), 1.14
(attack-surface order), 1.15 (intentional sink) and 1.16 (test categories).
Stub transport and fixtures: ``tests/jev_p1_stub.py``.
"""

from __future__ import annotations

import json

import pytest

from tests.jev_p1_stub import (  # noqa: F401 - fixtures are used by name
    _clean,
    _decision_ids,
    _has_jev,
    _p1,
    _write,
    keyed,
    keyless,
)

# ── 1.12 spec drift (#3863) ─────────────────────────────────────────────────


def _fee_repo(tmp_path, capped: bool):
    body = "require(f <= 1000); fee = f;" if capped else "fee = f;"
    return _write(tmp_path / "repo", {
        "src/Fee.sol": ("pragma solidity ^0.8.0;\ncontract Fee {\n  uint fee;\n"
                        f"  function setFee(uint f) external {{ {body} }}\n}}\n"),
        "README.md": "# Fee\nThe fee can never exceed 10%.\n",
    })


def _policies(tmp_path):
    p2 = tmp_path / "out" / "p2_threat_modeling"
    p2.mkdir(parents=True, exist_ok=True)
    (p2 / "expected-policies.json").write_text(json.dumps({"policies": [
        {"id": "POL-1", "source": "doc", "locus": "README.md", "function": "setFee",
         "statement": "The fee can never exceed 10%."}]}))


def _drift_rule(name, q, state):
    if name != "specDrift":
        return None
    return ("honoured", 0.9) if "require(f <= 1000)" in state["function"] else ("violated", 0.9)


def _recon(tmp_path, repo):
    from audit_core.phases.p1_fingerprinting.doc_recon import run_doc_recon

    return run_doc_recon(repo, {}, {}, output_dir=_p1(tmp_path), skip_tools=True).to_dict()


@pytest.mark.usefixtures("keyless")
def test_1_12_keyless_leaves_spec_drift_empty(tmp_path):
    repo = _fee_repo(tmp_path, capped=False)
    _policies(tmp_path)
    recon = _recon(tmp_path, repo)
    assert recon["specDrift"] == []
    assert not _has_jev(recon)


def test_1_12_violated_claim_is_a_lead_with_locus_and_id(tmp_path, monkeypatch):
    keyed(monkeypatch, _drift_rule)
    repo = _fee_repo(tmp_path, capped=False)
    _policies(tmp_path)
    recon = _recon(tmp_path, repo)
    [item] = recon["specDrift"]
    assert item["actual"] == "violated"
    assert item["location"] == "src/Fee.sol:setFee"
    assert item["claim"] == "The fee can never exceed 10%."
    assert item["jev"]["decisionId"] in _decision_ids(tmp_path / "out")
    assert "status" not in item  # a lead, not a finding


def test_1_12_honoured_claim_and_unsure_answer(tmp_path, monkeypatch):
    keyed(monkeypatch, _drift_rule)
    repo = _fee_repo(tmp_path, capped=True)
    _policies(tmp_path)
    assert _recon(tmp_path, repo)["specDrift"][0]["actual"] == "honoured"


def test_1_12_unsure_is_unknown_never_honoured(tmp_path, monkeypatch):
    keyed(monkeypatch, lambda n, q, s: ("honoured", 0.5) if n == "specDrift" else None)
    repo = _fee_repo(tmp_path, capped=True)
    _policies(tmp_path)
    assert _recon(tmp_path, repo)["specDrift"][0]["actual"] == "unknown"


# ── 1.13 fork-delta hunk class and risk (#3867) ─────────────────────────────


def _fork_source():
    from audit_core.phases.p1_fingerprinting.fork_delta import base_source

    base = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")
    forked = base.replace(
        "    function _mint(address to, uint value) internal {",
        "    function sweep(address to) external {\n"
        "        payable(to).transfer(address(this).balance);\n"
        "    }\n\n"
        "    function _mint(address to, uint value) internal {",
    ).replace("'Uniswap V2'", "'Fork V2'")
    assert forked.count("Fork V2") == 1
    return [("src/Token.sol", forked)]


def _fork_rule(name, q, state):
    if not name.startswith("h"):
        return None
    i = int(name[1:].split(".", 1)[0])
    hunk = state["hunks"][i]
    if name.endswith(".class"):
        return ("modified-logic", 0.9)
    return 4 if "Fork V2" in hunk["text"] else 1


def _fork(tmp_path):
    from audit_core.phases.p1_fingerprinting.fork_delta import run_fork_delta

    return run_fork_delta(_fork_source(), output_dir=_p1(tmp_path))


@pytest.mark.usefixtures("keyless")
def test_1_13_keyless_is_unchanged(tmp_path):
    from audit_core.phases.p1_fingerprinting.fork_delta import run_fork_delta

    art = _fork(tmp_path)
    assert not _has_jev(art)
    assert art == run_fork_delta(_fork_source())
    assert "transfer" in art["forks"][0]["changedHunks"][0]["snippet"]


@pytest.mark.usefixtures("keyless")
def test_1_13_score_orders_the_queue_and_match_is_untouched(tmp_path, monkeypatch):
    base = _fork(tmp_path / "a")
    keyed(monkeypatch, _fork_rule)
    art = _fork(tmp_path / "b")
    strip = ("changedHunks",)
    assert {k: v for k, v in art["forks"][0].items() if k not in strip} == \
        {k: v for k, v in base["forks"][0].items() if k not in strip}
    hunks = art["forks"][0]["changedHunks"]
    ids = _decision_ids(tmp_path / "b" / "out")
    for h in hunks:
        assert h["jev"]["risk"]["decisionId"] in ids
        assert h["jev"]["risk"]["heuristicValue"] == h["score"]
    cosmetic = next(h for h in hunks if "Fork V2" in h["snippet"])
    assert cosmetic["kind"] == "modified-logic"
    assert cosmetic["jev"]["class"]["heuristicValue"] == "cosmetic-string"
    # The Score is the ordering key: the hunk the model ranks highest leads,
    # where the weights put the injected sweep first.
    assert base["forks"][0]["changedHunks"][0]["kind"] == "added"
    assert hunks[0] is cosmetic
    start = cosmetic["startLine"]
    assert art["reviewOrder"][0].startswith(f"src/Token.sol:{start}-")


# ── 1.14 attack-surface order (#3870) ───────────────────────────────────────


def _surface_repo(tmp_path):
    filler = "".join(f"  uint public v{i};\n" for i in range(60))
    return _write(tmp_path / "repo", {
        "src/Big.sol": ("pragma solidity ^0.8.0;\ninterface I { function f() external; }\n"
                        "contract Big {\n" + filler +
                        "  function poke(I a, I b, I c) external { a.f(); b.f(); c.f(); }\n}\n"),
        "src/Small.sol": ("pragma solidity ^0.8.0;\ncontract Small {\n"
                          "  function drain(address payable to) external {"
                          " to.transfer(address(this).balance); }\n}\n"),
    })


def _surface(tmp_path, repo):
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        run_fingerprinting_questions,
    )

    return run_fingerprinting_questions(repo, {}, {}, {}, {}, output_dir=_p1(tmp_path)).to_dict()


@pytest.mark.usefixtures("keyless")
def test_1_14_keyless_is_unchanged(tmp_path):
    out = _surface(tmp_path, _surface_repo(tmp_path))
    assert [e["target"] for e in out["attackSurface"][:2]] == ["src/Big.sol", "src/Small.sol"]
    assert not _has_jev(out)


@pytest.mark.usefixtures("keyless")
def test_1_14_score_orders_the_top_five_without_changing_the_set(tmp_path, monkeypatch):
    base = _surface(tmp_path / "a", _surface_repo(tmp_path / "a"))
    stub = keyed(monkeypatch, lambda name, q, state: (
        4 if state["file"] == "src/Small.sol" else 1) if name.startswith("fn.") else None)
    out = _surface(tmp_path / "b", _surface_repo(tmp_path / "b"))
    targets = [e["target"] for e in out["attackSurface"]]
    assert targets[:2] == ["src/Small.sol", "src/Big.sol"]
    assert sorted(targets) == sorted(e["target"] for e in base["attackSurface"])
    small = out["attackSurface"][0]
    assert small["jev"]["heuristicValue"] > 0
    assert small["jev"]["entrypoints"]["drain()"]["decisionId"] in _decision_ids(tmp_path / "b" / "out")
    assert small["entryFunctions"] == ["drain()"]
    # The entrypoint's body is in the state the Score is asked about.
    sent = next(c[0] for c in stub.calls if c[0].get("file") == "src/Small.sol")
    assert "drain" in sent["entrypoints"]


# ── 1.15 intentional sink (#3875) ───────────────────────────────────────────

_SINKS = {
    "src/F.sol": ("pragma solidity ^0.8.0;\ncontract F {\n"
                  "  uint256 public protocolFees;\n  uint256 public burnedFees;\n"
                  "  function pay(uint a) external { protocolFees += a; burnedFees += a; }\n}\n"),
}
_SINK_POLICIES = {"policies": [{"statement": "protocolFees are burned forever"},
                               {"statement": "burnedFees are burned forever"}]}


def _completeness(tmp_path, repo):
    from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
        run_value_flow_completeness,
    )

    return run_value_flow_completeness(repo, expected_policies=_SINK_POLICIES,
                                       output_dir=_p1(tmp_path))


@pytest.mark.usefixtures("keyless")
def test_1_15_keyless_is_unchanged(tmp_path):
    out = _completeness(tmp_path, _write(tmp_path / "repo", _SINKS))
    assert {f["node"] for f in out["suppressed"]} == {"protocolFees", "burnedFees"}
    assert out["findings"] == []
    assert not _has_jev(out)


def test_1_15_suppression_needs_the_high_bar(tmp_path, monkeypatch):
    from audit_core import jev
    from audit_core.phases.p1_fingerprinting.jev_p1 import INTENTIONAL_SINK_TAU

    probs = {"protocolFees": 0.8, "burnedFees": 0.97}
    stub = keyed(monkeypatch, lambda name, q, state: probs[state["node"]]
                 if name == "intentional" else None)
    out = _completeness(tmp_path, _write(tmp_path / "repo", _SINKS))
    assert 0.8 >= jev.NOUL_YES and 0.8 < INTENTIONAL_SINK_TAU
    # The #1979 shape: a keyword match alone no longer hides the lock.
    assert [f["node"] for f in out["findings"]] == ["protocolFees"]
    assert out["findings"][0]["jev"]["suppressed"] is False
    # An explicit burn policy the model confirms stays suppressed.
    [supp] = out["suppressed"]
    assert supp["node"] == "burnedFees"
    assert supp["jev"]["heuristicValue"] == "intentional"
    assert supp["jev"]["decisionId"] in _decision_ids(tmp_path / "out")
    sent = next(c[0] for c in stub.calls if c[0].get("node") == "burnedFees")
    assert sent["policies"] == ["burnedFees are burned forever"]
    assert "src/F.sol:pay" in sent["functions"]


# ── 1.16 test categories from bodies (#3878) ────────────────────────────────

_SUITE = {
    "src/Vault.sol": "pragma solidity ^0.8.0;\ncontract Vault { function withdraw() external {} }\n",
    "test/Vault.t.sol": (
        "pragma solidity ^0.8.0;\n"
        "contract VaultTest {\n"
        "  function testWithdrawTwice() public { attacker.attack(); vault.withdraw(); }\n"
        "  function testOnlyOwnerCanPause() public { vault.pause(); }\n"
        "}\n"),
}


def _suite(tmp_path, repo):
    from dataclasses import asdict

    from audit_core.models import _strip_empty_jev
    from audit_core.phases.p1_fingerprinting.test_scan import run_test_scan

    return _strip_empty_jev(asdict(run_test_scan(repo, {}, {}, {}, output_dir=_p1(tmp_path),
                                                 skip_tools=True)))


@pytest.mark.usefixtures("keyless")
def test_1_16_keyless_is_unchanged(tmp_path):
    ts = _suite(tmp_path, _write(tmp_path / "repo", _SUITE))
    assert ts["categoriesTested"] == ["access-control"]
    assert not _has_jev(ts)


def test_1_16_body_decided_category_is_added_never_removed(tmp_path, monkeypatch):
    def rule(name, q, state):
        test, cat = name.split(".", 1)
        if test == "testWithdrawTwice" and cat == "reentrancy":
            return 0.92
        if test == "testWithdrawTwice" and cat == "flash-loan":
            return 0.5
        return 0.05

    stub = keyed(monkeypatch, rule)
    ts = _suite(tmp_path, _write(tmp_path / "repo", _SUITE))
    # #3169: the reentrancy test with an unrelated name is no longer untested;
    # the name-matched category stays though the body answer was no; the
    # unsure flash-loan answer adds nothing.
    assert ts["categoriesTested"] == ["access-control", "reentrancy"]
    rec = ts["jev"]["categoriesTested"]["reentrancy"]["test/Vault.t.sol:testWithdrawTwice"]
    assert rec["decisionId"] in _decision_ids(tmp_path / "out")
    assert ts["jev"]["heuristicValue"] == ["access-control"]
    [call] = [c for c in stub.calls if c[0].get("file") == "test/Vault.t.sol"]
    assert "attack" in call[0]["calledFunctions"]
