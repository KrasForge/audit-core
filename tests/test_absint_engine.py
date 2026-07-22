"""Abstract-interpretation engine core — CFG fixpoint + widening (#2100)."""

from __future__ import annotations

from audit_core.logic.absint.engine import CFG, fixpoint
from audit_core.logic.absint.sign import BOTTOM, TOP, SignDomain


class TestCFG:
    def test_nodes_and_preds(self):
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        assert cfg.nodes() == {"a", "b", "c"}
        assert cfg.preds()["b"] == ["a"]

    def test_loop_head_detected(self):
        # a -> b -> c -> b  (back edge to b)
        cfg = CFG("a", {"a": ("b",), "b": ("c",), "c": ("b",)})
        assert "b" in cfg.loop_heads()

    def test_no_loop(self):
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        assert cfg.loop_heads() == set()


class TestFixpoint:
    def test_straight_line_propagates_state(self):
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        dom = SignDomain()
        # Identity transfer: each node passes its in-state through.
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        assert out["a"] == "pos"
        assert out["c"] == "pos"

    def test_join_at_merge_point(self):
        # a -> c, b -> c ; but only 'a' is the start, so 'b' is unreachable (bottom).
        cfg = CFG("a", {"a": ("c",), "b": ("c",)})
        dom = SignDomain()
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        # c joins a's pos with b's bottom → pos.
        assert out["c"] == "pos"

    def test_conflicting_paths_join_to_top(self):
        cfg = CFG("start", {"start": ("a", "b"), "a": ("merge",), "b": ("merge",)})
        dom = SignDomain()

        def transfer(node: str, s: str) -> str:
            if node == "a":
                return "pos"
            if node == "b":
                return "neg"
            return s

        out = fixpoint(cfg, dom, transfer, entry_state="zero")
        assert out["merge"] == TOP  # pos ⊔ neg = top

    def test_loop_terminates_with_widening(self):
        # A loop: head -> body -> head. Widening guarantees termination.
        cfg = CFG("head", {"head": ("body",), "body": ("head",)})
        dom = SignDomain()
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        # Reaches a fixpoint without hitting the iteration cap.
        assert out["head"] in {"pos", TOP}

    def test_unreachable_node_is_bottom(self):
        cfg = CFG("a", {"a": ("b",), "isolated": ("b",)})
        dom = SignDomain()
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        assert out["isolated"] == BOTTOM


class TestSignDomain:
    def test_of(self):
        assert SignDomain.of(-3) == "neg"
        assert SignDomain.of(0) == "zero"
        assert SignDomain.of(5) == "pos"

    def test_lattice_laws(self):
        d = SignDomain()
        assert d.join("bottom", "pos") == "pos"
        assert d.join("pos", "neg") == TOP
        assert d.leq("bottom", "pos") and d.leq("pos", TOP)
        assert not d.leq("pos", "neg")
