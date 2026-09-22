"""Structural autofix templates (#2098)."""

from __future__ import annotations

from audit_core.autofix import (
    STDLIB,
    RewriteRule,
    apply_rule,
    apply_rules,
    declined_rewrites,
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


class TestNamedArgumentCallSites:
    """A hole must bind a whole argument, not a fragment of one. (#3907)

    On the Whitechain bridge the applier emitted
    `IERC20Upgradeable(...).safeTransfer({ to: to, amount: amount });` from a
    `transfer({ to: to, amount: amount });` call site. Solidity requires a named
    argument to match the callee's declaration, and OpenZeppelin's
    `safeTransfer` declares that parameter `value`, so the emitted diff could
    not compile. The comma inside the `{...}` was consumed as the rule's own
    argument separator, so the holes bound `{ to: to` and `amount: amount }`.
    """

    def test_named_argument_transfer_is_not_rewritten(self):
        rule = _rule("unsafe-to-safe-transfer")
        src = "t.transfer({ to: to, amount: amount });"
        out, rewrites = apply_rule(rule, src)
        assert out == src
        assert rewrites == []

    def test_named_argument_transfer_from_is_not_rewritten(self):
        # The sibling rule shares the mechanism; it was latent, not absent.
        rule = _rule("unsafe-to-safe-transfer-from")
        src = "t.transferFrom({ from: f, to: to, amount: amount });"
        out, rewrites = apply_rule(rule, src)
        assert out == src
        assert rewrites == []

    def test_the_refusal_is_reported_not_dropped(self):
        rule = _rule("unsafe-to-safe-transfer")
        declined = declined_rewrites(rule, "t.transfer({ to: to, amount: amount });")
        assert [d.line for d in declined] == [1]
        assert declined[0].rule_id == "unsafe-to-safe-transfer"

    def test_a_positional_call_with_a_nested_call_still_fires(self):
        # The guard must not cost the ordinary case: `address(this)` contains no
        # comma, and `IERC20(t)` closes its own bracket.
        rule = _rule("unsafe-to-safe-transfer-from")
        out, rewrites = apply_rule(rule, "IERC20(t).transferFrom(address(this), to, amt);")
        assert out == "IERC20(t).safeTransferFrom(address(this), to, amt);"
        assert len(rewrites) == 1

    def test_a_positional_call_still_fires(self):
        rule = _rule("unsafe-to-safe-transfer")
        out, rewrites = apply_rule(rule, "token.transfer(recipient, 100);")
        assert out == "token.safeTransfer(recipient, 100);"
        assert len(rewrites) == 1
