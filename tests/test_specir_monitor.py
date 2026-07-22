"""Lower SpecIR to p10 runtime monitors (#2064)."""

from __future__ import annotations

from audit_core.specir import forall, ge, get, old, var
from audit_core.specir_monitor import monitors_from_terms, to_monitor

# Verified in p5: totalAssets never decreases across an action.
NON_DECREASING = ge(get("vault", "totalAssets"), old(get("vault", "totalAssets")))
SOLVENCY = ge(get("vault", "totalAssets"), get("vault", "totalLiabilities"))
QUANTIFIED = forall("u", "holders", ge(get("t", "totalSupply"), get("t", "balanceOf", var("u"))))


class TestMonitorableProperty:
    def test_predicate_and_reads(self):
        m = to_monitor(SOLVENCY, name="solvency")
        assert m.monitorable
        assert m.predicate == "(vault.totalAssets() >= vault.totalLiabilities())"
        assert set(m.reads) == {("vault", "totalAssets"), ("vault", "totalLiabilities")}

    def test_invariant_text_traces_back_to_property(self):
        m = to_monitor(SOLVENCY, name="solvency")
        assert m.invariant == "(vault.totalAssets() >= vault.totalLiabilities())"
        assert m.trigger.startswith("invariant broken on-chain:")
        assert m.threshold == "predicate == false"

    def test_old_becomes_a_tracked_value(self):
        m = to_monitor(NON_DECREASING)
        assert m.monitorable
        assert m.tracked == (("_pre_vault_totalAssets", "vault.totalAssets()"),)


class TestDegradation:
    def test_quantified_property_not_monitorable_inline(self):
        m = to_monitor(QUANTIFIED)
        assert not m.monitorable
        assert "quantified" in m.skipped_reason


class TestToDict:
    def test_monitorable_dict(self):
        d = to_monitor(SOLVENCY, name="solvency").to_dict()
        assert d["type"] == "invariant"
        assert d["monitorable"] is True
        assert d["predicate"]
        assert {r["accessor"] for r in d["reads"]} == {"totalAssets", "totalLiabilities"}

    def test_tracked_in_dict(self):
        d = to_monitor(NON_DECREASING).to_dict()
        assert d["tracked"][0]["expr"] == "vault.totalAssets()"

    def test_skipped_dict(self):
        d = to_monitor(QUANTIFIED).to_dict()
        assert d["monitorable"] is False and "skippedReason" in d and "predicate" not in d


def test_monitors_from_terms_batch():
    out = monitors_from_terms({"solvency": SOLVENCY, "nondec": NON_DECREASING, "q": QUANTIFIED})
    assert [m["name"] for m in out] == ["solvency", "nondec", "q"]
    assert out[0]["monitorable"] and not out[2]["monitorable"]
