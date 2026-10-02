"""Rows 3.2 (#3740) and 3.3 (#3748): the answers p0 and p1 recorded, read in p3.

Neither row asks anything: each reads an answer another phase recorded (p0's
per-file "is this target code?", p1's per-bucket protocol category) and applies
it beside the heuristic. So every keyed test also asserts the transport was
never called.
"""

from __future__ import annotations

from pathlib import Path

from audit_core import jev, jev_questions
from tests import test_jev_p3 as base

# The shared fixtures, bound by assignment so each module collects them.
_reset = base._reset
keyless = base.keyless
stub = base.stub
repo = base.repo
out = base.out

# ── 3.3: drop filter reads p0's per-file answer (#3748) ────────────────────


def _p0_record(p: float, did: str = "JEV-00000000000000a1") -> dict:
    return {"decisionId": did, "primitive": "noul", "answer": p, "probability": p}


def _sa_files(*files: str) -> dict:
    return {"runs": [{"tool": "slither", "findings": [
        {"detector": "x", "file": f, "line": 3} for f in files]}]}


SCOPE_ANSWERS = {"jev": {"inScope": {"files": {
    "test/Core.sol": _p0_record(0.95),
    "src/Mock.sol": _p0_record(0.05, "JEV-00000000000000a2"),
    "src/Vault.sol": _p0_record(0.5, "JEV-00000000000000a3"),
}}}}


def test_scope_drop_keyless_is_unchanged(keyless):
    from audit_core.phases.p3_automated_triage._sa_merge import drop_out_of_scope_findings

    files = ("test/Core.sol", "src/Mock.sol", "src/Vault.sol")
    with_answers = drop_out_of_scope_findings(_sa_files(*files), SCOPE_ANSWERS)
    without = drop_out_of_scope_findings(_sa_files(*files), {})
    assert with_answers == without
    assert "jev" not in with_answers


def test_scope_drop_follows_the_answer(stub):
    from audit_core.phases.p3_automated_triage import jev_p3
    from audit_core.phases.p3_automated_triage._sa_merge import drop_out_of_scope_findings

    base = drop_out_of_scope_findings(_sa_files("test/Core.sol"), {})
    assert base["outOfScopeFindingsDropped"] == 1      # the directory guess drops it
    res = drop_out_of_scope_findings(
        _sa_files("test/Core.sol", "src/Mock.sol", "src/Vault.sol"), SCOPE_ANSWERS)
    kept = [f["file"] for f in res["runs"][0]["findings"]]
    assert kept == ["test/Core.sol", "src/Vault.sol"]  # #3514 kept, #3478 dropped, unknown stands
    assert res["outOfScopeDropReasons"] == {jev_p3.NOT_TARGET_REASON: 1}
    recs = res["jev"]["inScope"]
    assert recs["test/Core.sol"]["applied"] and recs["test/Core.sol"]["heuristicValue"] != "kept"
    assert recs["src/Mock.sol"]["heuristicValue"] == "kept"
    assert recs["src/Vault.sol"]["applied"] is False
    assert not stub.calls                              # it reads p0's answer, asks nothing


def test_scope_lists_outrank_the_answer(stub):
    from audit_core.phases.p3_automated_triage._sa_merge import drop_out_of_scope_findings

    scope = {**SCOPE_ANSWERS, "outOfScope": ["test/Core.sol"],
             "inScope": ["src/Mock.sol", "test/Core.sol", "src/Vault.sol"]}
    res = drop_out_of_scope_findings(_sa_files("test/Core.sol", "src/Mock.sol"), scope)
    assert [f["file"] for f in res["runs"][0]["findings"]] == ["src/Mock.sol"]


def test_merge_keeps_both_producers_jev_records(stub):
    from audit_core.phases.p3_automated_triage._sa_merge import merge_into

    a = {"runs": [], "jev": {"ruleCategories": {"bridge": {"decisionId": "JEV-1"}}}}
    b = {"runs": [], "jev": {"inScope": {"x.sol": {"decisionId": "JEV-2"}}}}
    merged = merge_into(a, b)
    assert set(merged["jev"]) == {"ruleCategories", "inScope"}


# ── 3.2: custom-rule categories from the 1.2 Nouls (#3740) ──────────────────


def _record_category(root: Path, bucket: str, p: float) -> str:
    q = jev_questions.PROTOCOL_CATEGORY[bucket]
    did = "JEV-" + (bucket.encode().hex() + "0" * 16)[:16]
    jev.record_decisions(root, [{"id": did, "phase": "p1", "question": q.instructions,
                                 "name": bucket, "primitive": "noul", "answer": p,
                                 "probability": p, "modelVersion": "jev-test-1",
                                 "consumer": "p1_fingerprinting/fingerprint.json#category"}])
    return did


def _custom(repo, out, fingerprint, attack_surface=None):
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        run_custom_pattern_matching,
    )

    return run_custom_pattern_matching(repo, fingerprint, attack_surface or {}, {},
                                       output_dir=out, skip_tools=True).to_dict()


def test_bucket_rule_categories_match_both_tables():
    from audit_core.phases.p3_automated_triage import jev_p3
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import CATEGORY_TRIGGERS

    assert set(jev_p3.BUCKET_RULE_CATEGORIES) == set(jev_questions.PROTOCOL_CATEGORIES)
    assert {c for cs in jev_p3.BUCKET_RULE_CATEGORIES.values() for c in cs} <= set(CATEGORY_TRIGGERS)


def test_rule_categories_keyless_is_unchanged(keyless, repo, out):
    _record_category(out.parent, "amm-dex", 0.95)
    a = _custom(repo, out, {"category": "bridge-messaging"})
    b = _custom(repo, None, {"category": "bridge-messaging"})
    assert a == b and "jev" not in a


def test_rule_categories_activate_from_the_answer(stub, repo, out):
    did = _record_category(out.parent, "amm-dex", 0.95)
    sa = _custom(repo, out, {"category": ""})          # the #2939 shape: no token reaches
    assert {"defi-math", "mev-ordering"} <= set(sa["customRuleSets"])
    rec = sa["jev"]["ruleCategories"]["defi-math"]
    assert rec == {"decisionId": did, "probability": 0.95, "bucket": "amm-dex",
                   "heuristicValue": False, "active": True}
    assert not stub.calls


def test_rule_category_dropped_only_when_every_bucket_says_no(stub, repo, out):
    _record_category(out.parent, "bridge-messaging", 0.05)
    sa = _custom(repo, out, {"category": "bridge-messaging"})
    assert "bridge" not in sa["customRuleSets"]
    assert sa["jev"]["ruleCategories"]["bridge"]["heuristicValue"] is True
    # a dependency token is evidence the category answer does not speak to
    sa = _custom(repo, out, {"category": "bridge-messaging"},
                 {"dependencies": [{"type": "layerzero"}]})
    assert "bridge" in sa["customRuleSets"]
