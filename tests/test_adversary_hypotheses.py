"""Golden fixtures and wiring for the Phase-2.1.7 adversary-hypothesis pass.

Covers taxonomy rows 22.3 (collusion/cartel), 22.6 (sybil), 22.8 (principal-
agent). Row 22.9 (auction/mechanism gaming) is owned by the equilibrium solver
and must never appear here.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.models import AdversaryHypotheses, AdversaryHypothesis
from audit_core.phases.p2_threat_modeling.adversary_hypotheses import (
    run_adversary_hypotheses,
)

# A genuine multi-party surface: two privileged agents + one open participant.
ACTORS_MULTI = {"actors": [
    {"name": "Admin", "trustLevel": "trusted", "powers": ["setFee", "upgrade"], "type": "admin"},
    {"name": "Operator", "trustLevel": "semi-trusted", "powers": ["rebalance"], "type": "operator"},
    {"name": "Depositor", "trustLevel": "untrusted", "powers": ["deposit", "withdraw"], "type": "user"},
]}

# A single trusted actor — no coalition, no open identity surface.
ACTORS_SINGLE = {"actors": [
    {"name": "Owner", "trustLevel": "trusted", "powers": ["upgrade"], "type": "admin"},
]}

# Two pairs of actors sharing a name — these previously slugged to identical
# hypothesis ids (e.g. both "Admin" → adv-22.3-admin / adv-22.8-admin).
ACTORS_DUP = {"actors": [
    {"name": "Admin", "trustLevel": "trusted", "powers": ["setFee"], "type": "admin"},
    {"name": "Admin", "trustLevel": "trusted", "powers": ["upgrade"], "type": "admin"},
    {"name": "User", "trustLevel": "untrusted", "powers": ["deposit"], "type": "user"},
    {"name": "User", "trustLevel": "untrusted", "powers": ["deposit"], "type": "user"},
]}

_ALLOWED_ROWS = {"22.3", "22.6", "22.8"}


def _lenses(result: dict) -> set[str]:
    return {h["lens"] for h in result["hypotheses"]}


def _rows(result: dict) -> set[str]:
    return {h["bugClass"] for h in result["hypotheses"]}



def test_multi_actor_surfaces_every_applicable_lens(tmp_path):
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_MULTI)
    assert r["status"] == "run"
    assert _lenses(r) == {"collusion", "sybil", "principal-agent"}
    assert r["lensesEvaluated"] == 3
    # one stub per applicable lens, at minimum
    for lens in ("collusion", "sybil", "principal-agent"):
        assert any(h["lens"] == lens for h in r["hypotheses"])


def test_rows_are_only_22_3_22_6_22_8_never_22_9(tmp_path):
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_MULTI)
    assert _rows(r) <= _ALLOWED_ROWS
    assert "22.9" not in _rows(r)
    # lens ↔ bugClass mapping is stable
    for h in r["hypotheses"]:
        assert {
            "collusion": "22.3", "sybil": "22.6", "principal-agent": "22.8",
        }[h["lens"]] == h["bugClass"]


def test_single_trusted_actor_has_no_collusion_or_sybil(tmp_path):
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_SINGLE)
    lenses = _lenses(r)
    assert "collusion" not in lenses  # no coalition with one party
    assert "sybil" not in lenses      # a trusted actor is not an open identity


def test_no_inputs_is_planned_and_empty(tmp_path):
    r = run_adversary_hypotheses(tmp_path)
    assert r["status"] == "planned"
    assert r["hypotheses"] == []
    assert r["lensesEvaluated"] == 0


def test_every_hypothesis_has_a_review_pointer(tmp_path):
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_MULTI)
    assert r["hypotheses"]
    for h in r["hypotheses"]:
        assert h["reviewRef"].startswith("P4C:")
        assert h["strategy"]
        assert h["preconditions"]
        assert h["confidence"] == "candidate"
        assert 0.0 <= h["plausibility"] <= 1.0
        assert 0.0 <= h["estProfit"] <= 1.0


def test_ranked_by_score_and_topk_capped(tmp_path):
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_MULTI, top_k=2)
    scores = [h["score"] for h in r["hypotheses"]]
    assert scores == sorted(scores, reverse=True)
    # top_k caps the count but every applicable lens is still represented
    assert _lenses(r) == {"collusion", "sybil", "principal-agent"}


def test_score_is_plausibility_times_estprofit(tmp_path):
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_MULTI)
    for h in r["hypotheses"]:
        assert abs(h["score"] - round(h["estProfit"] * h["plausibility"], 4)) < 1e-9


def test_direct_custody_makes_principal_agent_quantifiable(tmp_path):
    # Direct custody raises the principal-agent profit estimate above the
    # quantifiable bar, which tags the profitability-ledger / incentive-sim
    # hand-off in the review pointer.
    r = run_adversary_hypotheses(
        tmp_path, actors=ACTORS_MULTI,
        value_flow={"valueCustody": {"direct": ["Vault"]}},
    )
    pa = [h for h in r["hypotheses"] if h["lens"] == "principal-agent"]
    assert pa
    assert all(h["estProfit"] >= 0.6 for h in pa)
    assert any("handoff=" in h["reviewRef"] for h in pa)


def test_duplicate_actor_names_get_unique_ids(tmp_path):
    # Two "Admin" and two "User" actors must not collide to identical ids.
    r = run_adversary_hypotheses(tmp_path, actors=ACTORS_DUP)
    ids = [h["id"] for h in r["hypotheses"]]
    assert ids  # non-empty
    assert len(ids) == len(set(ids))  # every id is unique
    # the disambiguated id stays embedded in its review pointer
    for h in r["hypotheses"]:
        assert h["id"] in h["reviewRef"]
    # within the collusion lens the two Admins / two Users take an index suffix
    collusion_ids = {h["id"] for h in r["hypotheses"] if h["lens"] == "collusion"}
    assert collusion_ids == {
        "adv-22.3-admin", "adv-22.3-admin-2",
        "adv-22.3-user", "adv-22.3-user-2",
    }


def test_same_named_parties_still_form_a_coalition(tmp_path):
    # The collusion partner list was filtered by name, so two actors both called
    # "Operator" removed each other and the cartel collapsed to a lone actor —
    # emitting "Operator coordinates off-protocol with  to act in lockstep", a
    # dangling "with" that lands verbatim in the report's Strategy column and
    # tells an auditor to review a one-party cartel. (#2537)
    actors = {"actors": [
        {"name": "Operator", "trustLevel": "trusted"},
        {"name": "Operator", "trustLevel": "trusted"},
    ]}
    r = run_adversary_hypotheses(tmp_path, actors=actors)
    collusion = [h for h in r["hypotheses"] if h["lens"] == "collusion"]
    assert len(collusion) == 2
    for h in collusion:
        assert h["actors"] == ["Operator", "Operator"]  # both parties named
        assert "with Operator to" in h["strategy"]      # no dangling "with"


def test_same_named_twin_is_kept_as_a_cartel_partner(tmp_path):
    # With two "Operator"s and one "User", each Operator hypothesis named only
    # "User" and omitted the other Operator — the most obvious cartel partner —
    # because the partner filter matched on name rather than identity. (#2537)
    actors = {"actors": [
        {"name": "Operator", "trustLevel": "trusted"},
        {"name": "Operator", "trustLevel": "trusted"},
        {"name": "User", "trustLevel": "untrusted"},
    ]}
    r = run_adversary_hypotheses(tmp_path, actors=actors)
    ops = [h for h in r["hypotheses"]
           if h["lens"] == "collusion" and h["actors"][0] == "Operator"]
    assert len(ops) == 2
    for h in ops:
        assert h["actors"].count("Operator") == 2
        assert "User" in h["actors"]


def test_uniquify_disambiguates_repeats():
    from audit_core.phases.p2_threat_modeling.adversary_hypotheses import _uniquify

    seen: set[str] = set()
    assert _uniquify("admin", seen) == "admin"
    assert _uniquify("admin", seen) == "admin-2"
    assert _uniquify("admin", seen) == "admin-3"
    # a name that already slugs to the suffixed form still stays collision-free
    assert _uniquify("admin-2", seen) == "admin-2-2"


# ── schema round-trip ────────────────────────────────────────────────────────

def test_schema_round_trips():
    obj = AdversaryHypotheses(
        status="run", lensesEvaluated=1, topK=12,
        hypotheses=[AdversaryHypothesis(
            id="adv-22.3-x", lens="collusion", bugClass="22.3",
            actors=["A", "B"], strategy="s", preconditions=["p"],
            estProfit=0.5, plausibility=0.6, score=0.3, reviewRef="P4C:x")],
    )
    d = obj.to_dict()
    assert d["hypotheses"][0]["bugClass"] == "22.3"
    # round-trips back through the dataclass
    rebuilt = AdversaryHypotheses(
        status=d["status"], lensesEvaluated=d["lensesEvaluated"],
        topK=d["topK"],
        hypotheses=[AdversaryHypothesis(**h) for h in d["hypotheses"]],
        notes=d["notes"],
    )
    assert rebuilt.to_dict() == d


def test_artefact_passes_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p2 = out / "p2_threat_modeling"
    p2.mkdir(parents=True)
    res = run_adversary_hypotheses(tmp_path, actors=ACTORS_MULTI)
    (p2 / "adversary-hypotheses.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("adversary-hypotheses.json")
        and i["severity"] == "error"
    ]
    assert bad == []


# ── CLI / MCP / render fold ───────────────────────────────────────────────────

def _seed(outdir: Path) -> None:
    fp_dir = outdir / "p1_fingerprinting"
    fp_dir.mkdir(parents=True)
    (fp_dir / "fingerprint.json").write_text(json.dumps({"category": "vault"}))
    (fp_dir / "actors.json").write_text(json.dumps(ACTORS_MULTI))


def test_cli_writes_artifact(tmp_path, monkeypatch):
    outdir = tmp_path / "out"
    _seed(outdir)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "adversary-hypotheses", str(tmp_path),
         "--output-dir", str(outdir)])
    main()
    data = json.loads(
        (outdir / "p2_threat_modeling" / "adversary-hypotheses.json").read_text())
    assert data["status"] == "run"
    assert _lenses(data) == {"collusion", "sybil", "principal-agent"}


def test_mcp_tool_writes(tmp_path):
    from audit_core.mcp_server import adversary_hypotheses

    outdir = tmp_path / "out"
    _seed(outdir)
    asyncio.run(adversary_hypotheses(str(tmp_path), str(outdir)))
    data = json.loads(
        (outdir / "p2_threat_modeling" / "adversary-hypotheses.json").read_text())
    assert data["hypotheses"]


def test_render_markdown():
    from audit_core.render import render

    r = run_adversary_hypotheses(Path("."), actors=ACTORS_MULTI)
    md = render("adversary-hypotheses.json", r)
    assert "Adversary-Hypothesis Elicitation" in md
    assert "22.3" in md
