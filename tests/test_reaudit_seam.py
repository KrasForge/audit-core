"""Cross-layer incremental re-audit seam — diff → facts → derivations → finding delta (#2109)."""

from __future__ import annotations

from audit_core.reaudit_seam import reaudit

# A tiny ruleset: a finding fires when a function has an external call and no guard.
_RULES = """
vuln(F) :- extcall(F), not guarded(F).
"""
_OUTPUTS = ["vuln"]


def _facts_for(path: str, text: str):
    """Toy fact extractor: each non-empty line is 'pred arg' → a fact."""
    facts: dict[str, list[tuple]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        pred, _, arg = line.partition(" ")
        facts.setdefault(pred, []).append((arg.strip(),))
    return facts


class TestFreshRun:
    def test_first_run_is_full(self):
        sources = [("a.sol", "extcall foo")]
        state, res = reaudit(None, sources, extract_facts=_facts_for,
                             rules_text=_RULES, outputs=_OUTPUTS)
        # foo has an extcall and no guard → vuln(foo).
        assert res.finding_delta.added["vuln"] == {("foo",)}
        assert res.file_stats.recomputed == ("a.sol",)
        assert state.result_for("a.sol") == {"extcall": [("foo",)]}


class TestIncrementalReuse:
    def _baseline(self):
        sources = [("a.sol", "extcall foo"), ("b.sol", "extcall bar\nguarded bar")]
        return reaudit(None, sources, extract_facts=_facts_for,
                       rules_text=_RULES, outputs=_OUTPUTS)

    def test_unchanged_file_reused_and_no_delta(self):
        state, _ = self._baseline()
        # Re-run with identical sources → nothing recomputed, empty finding delta.
        same = [("a.sol", "extcall foo"), ("b.sol", "extcall bar\nguarded bar")]
        _, res = reaudit(state, same, extract_facts=_facts_for,
                         rules_text=_RULES, outputs=_OUTPUTS)
        assert set(res.file_stats.reused) == {"a.sol", "b.sol"}
        assert res.file_stats.recomputed == ()
        assert res.unchanged
        assert res.finding_delta.is_empty

    def test_adding_guard_removes_finding(self):
        state, base = self._baseline()
        assert base.finding_delta.added["vuln"] == {("foo",)}
        # Guard foo in a.sol → vuln(foo) should be retracted.
        changed = [("a.sol", "extcall foo\nguarded foo"),
                   ("b.sol", "extcall bar\nguarded bar")]
        _, res = reaudit(state, changed, extract_facts=_facts_for,
                         rules_text=_RULES, outputs=_OUTPUTS)
        assert res.file_stats.recomputed == ("a.sol",)
        assert res.file_stats.reused == ("b.sol",)
        assert res.finding_delta.removed["vuln"] == {("foo",)}
        assert res.evaluated

    def test_new_extcall_adds_finding(self):
        state, _ = self._baseline()
        changed = [("a.sol", "extcall foo"),
                   ("b.sol", "extcall bar\nguarded bar"),
                   ("c.sol", "extcall baz")]
        _, res = reaudit(state, changed, extract_facts=_facts_for,
                         rules_text=_RULES, outputs=_OUTPUTS)
        assert res.finding_delta.added["vuln"] == {("baz",)}
        assert "c.sol" in res.file_stats.recomputed


class TestShortCircuit:
    def test_change_not_feeding_rules_short_circuits(self):
        # `note` appears in no rule body → a diff touching only it can't change findings.
        sources = [("a.sol", "extcall foo\nnote hello")]
        state, _ = reaudit(None, sources, extract_facts=_facts_for,
                           rules_text=_RULES, outputs=_OUTPUTS)
        changed = [("a.sol", "extcall foo\nnote goodbye")]
        _, res = reaudit(state, changed, extract_facts=_facts_for,
                         rules_text=_RULES, outputs=_OUTPUTS)
        assert res.file_stats.recomputed == ("a.sol",)  # file did change...
        assert not res.evaluated  # ...but the fact delta feeds no rule → no re-derivation
        assert res.finding_delta.is_empty


class TestToDict:
    def test_shape(self):
        state, res = reaudit(None, [("a.sol", "extcall foo")], extract_facts=_facts_for,
                             rules_text=_RULES, outputs=_OUTPUTS)
        d = res.to_dict()
        assert d["summary"]["findingsAdded"] == 1
        assert d["files"]["recomputed"] == ["a.sol"]
        assert d["evaluated"] is True

    def test_deleted_file_removes_its_findings(self):
        sources = [("a.sol", "extcall foo"), ("b.sol", "extcall bar")]
        state, _ = reaudit(None, sources, extract_facts=_facts_for,
                           rules_text=_RULES, outputs=_OUTPUTS)
        # Drop b.sol entirely.
        _, res = reaudit(state, [("a.sol", "extcall foo")], extract_facts=_facts_for,
                         rules_text=_RULES, outputs=_OUTPUTS)
        assert res.file_stats.removed == ("b.sol",)
        assert res.finding_delta.removed["vuln"] == {("bar",)}
