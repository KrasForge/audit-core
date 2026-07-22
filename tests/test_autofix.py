"""Structural autofix templates (#2098)."""

from __future__ import annotations

from audit_core.autofix import (
    STDLIB,
    RewriteRule,
    apply_rule,
    apply_rules,
)


def _rule(rid):
    return next(r for r in STDLIB if r.id == rid)


class TestApplyRule:
    def test_tx_origin_rewrite(self):
        rule = _rule("tx-origin-to-msg-sender")
        out, rewrites = apply_rule(rule, "require(tx.origin == owner);")
        assert out == "require(msg.sender == owner);"
        assert len(rewrites) == 1
        assert rewrites[0].line == 1

    def test_hole_capture_and_reuse(self):
        rule = _rule("wrap-unchecked-send")
        out, rewrites = apply_rule(rule, "payable(to).send(amount);")
        assert out == 'require(payable(to).send(amount), "send failed");'
        assert len(rewrites) == 1

    def test_multi_hole_rule(self):
        rule = _rule("unsafe-to-safe-transfer")
        out, _ = apply_rule(rule, "token.transfer(recipient, 100);")
        assert out == "token.safeTransfer(recipient, 100);"

    def test_no_match_is_noop(self):
        rule = _rule("tx-origin-to-msg-sender")
        out, rewrites = apply_rule(rule, "uint256 x = 1;")
        assert out == "uint256 x = 1;"
        assert rewrites == []

    def test_multiple_occurrences(self):
        rule = _rule("tx-origin-to-msg-sender")
        out, rewrites = apply_rule(rule, "a = tx.origin; b = tx.origin;")
        assert out.count("msg.sender") == 2
        assert len(rewrites) == 2


class TestApplyRules:
    def test_rules_compose(self):
        src = "require(tx.origin == o); token.transfer(a, b);"
        out, rewrites = apply_rules(list(STDLIB), src)
        assert "msg.sender" in out
        assert "safeTransfer" in out
        assert {r.rule_id for r in rewrites} >= {"tx-origin-to-msg-sender", "unsafe-to-safe-transfer"}


class TestCustomRule:
    def test_custom_rewrite_rule(self):
        rule = RewriteRule("assert-to-require", "assert(:[c]);", "require(:[c]);")
        out, _ = apply_rule(rule, "assert(x > 0);")
        assert out == "require(x > 0);"
