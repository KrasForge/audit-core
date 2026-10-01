"""Phase 1 consumers of the typed-decision model (#3713): docs, forks, surface.

Rows 1.12 (spec drift per claim), 1.13 (fork-delta hunk class and risk), 1.14
(attack-surface order), 1.15 (intentional sink) and 1.16 (test categories).
Stub transport and fixtures: ``tests/jev_p1_stub.py``.
"""

from __future__ import annotations

import json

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


def test_1_12_keyless_leaves_spec_drift_empty(tmp_path, keyless):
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
