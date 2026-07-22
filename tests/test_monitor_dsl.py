"""Monitoring DSL / event-pattern IR (#2110)."""

from __future__ import annotations

import pytest

from audit_core.monitor_dsl import (
    Aggregate,
    Constraint,
    Correlation,
    EventMatch,
    EventPattern,
    Sequence,
    Window,
    agg,
    c,
    correlate,
    event,
    parse,
    render,
    seq,
)


class TestBuilders:
    def test_event_with_constraints(self):
        e = event("Transfer", c("amount", ">", 1000))
        assert isinstance(e, EventMatch)
        assert e.event == "Transfer"
        assert e.constraints == (Constraint("amount", ">", "1000"),)

    def test_c_rejects_bad_operator(self):
        with pytest.raises(ValueError):
            c("x", "=~", 1)

    def test_seq_with_int_window(self):
        s = seq(event("A"), event("B"), within=2)
        assert s.window == Window(2, "blocks")
        assert [e.event for e in s.steps] == ["A", "B"]  # type: ignore[attr-defined]

    def test_agg_validation(self):
        with pytest.raises(ValueError):
            agg("Transfer", "median", ">", 1)
        a = agg("Transfer", "sum", ">", 1000, field_="amount", within=(50, "blocks"))
        assert a.func == "sum" and a.field == "amount" and a.window == Window(50, "blocks")

    def test_correlate(self):
        corr = correlate(seq(event("Borrow"), event("Liquidate")), "victim")
        assert corr.keys == ("victim",)


class TestEventNames:
    def test_sequence_flattens(self):
        s = seq(event("A"), event("B"), event("A"))
        assert s.event_names() == ["A", "B", "A"]

    def test_pattern_dedupes(self):
        p = EventPattern("p", seq(event("A"), event("B"), event("A")))
        assert p.event_names() == ["A", "B"]

    def test_correlation_delegates(self):
        corr = correlate(seq(event("X"), event("Y")), "id")
        assert corr.event_names() == ["X", "Y"]


class TestToDict:
    def test_event_pattern_shape(self):
        p = EventPattern(
            "sandwich",
            seq(event("Borrow"), event("OracleUpdate"), event("Liquidate"), within=1),
            provenance={"finding": "F-1"},
        )
        d = p.to_dict()
        assert d["name"] == "sandwich"
        assert d["events"] == ["Borrow", "OracleUpdate", "Liquidate"]
        assert d["body"]["kind"] == "sequence"
        assert d["body"]["window"] == {"amount": 1, "unit": "blocks"}
        assert d["provenance"] == {"finding": "F-1"}

    def test_aggregate_dict(self):
        a = agg("Transfer", "sum", ">", "1000000", field_="amount", within=50)
        assert a.to_dict() == {
            "kind": "aggregate", "event": "Transfer", "func": "sum",
            "field": "amount", "op": ">", "threshold": "1000000",
            "window": {"amount": 50, "unit": "blocks"},
        }


class TestParser:
    def test_single_event(self):
        p = parse("Transfer")
        assert isinstance(p.body, EventMatch) and p.body.event == "Transfer"

    def test_event_with_constraint(self):
        p = parse("Transfer(amount > 1000000)")
        assert isinstance(p.body, EventMatch)
        assert p.body.constraints == (Constraint("amount", ">", "1000000"),)

    def test_sequence_with_window(self):
        p = parse("Borrow -> OracleUpdate -> Liquidate WITHIN 1 block")
        assert isinstance(p.body, Sequence)
        assert p.body.event_names() == ["Borrow", "OracleUpdate", "Liquidate"]
        assert p.body.window == Window(1, "blocks")

    def test_count_aggregate(self):
        p = parse("COUNT(Transfer) > 5 WITHIN 100 blocks")
        assert isinstance(p.body, Aggregate)
        assert p.body.func == "count" and p.body.field == "*"
        assert p.body.op == ">" and p.body.threshold == "5"
        assert p.body.window == Window(100, "blocks")

    def test_sum_field_aggregate(self):
        p = parse("SUM(Transfer.amount) > 1000000 WITHIN 50 seconds")
        assert isinstance(p.body, Aggregate)
        assert p.body.event == "Transfer" and p.body.field == "amount"
        assert p.body.window == Window(50, "seconds")

    def test_correlation(self):
        p = parse("Borrow -> Liquidate WHERE victim")
        assert isinstance(p.body, Correlation)
        assert p.body.keys == ("victim",)
        assert isinstance(p.body.body, Sequence)

    def test_correlation_with_window(self):
        p = parse("Borrow -> Liquidate WITHIN 2 blocks WHERE victim, token")
        assert isinstance(p.body, Correlation)
        assert p.body.keys == ("victim", "token")
        inner = p.body.body
        assert isinstance(inner, Sequence) and inner.window == Window(2, "blocks")

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            parse("   ")

    def test_name_inferred_from_first_event(self):
        assert parse("Borrow -> Liquidate").name == "Borrow"
        assert parse("Borrow -> Liquidate", name="my_monitor").name == "my_monitor"


class TestRoundTrip:
    @pytest.mark.parametrize("text", [
        "Transfer(amount > 1000000)",
        "Borrow -> OracleUpdate -> Liquidate WITHIN 1 blocks",
        "COUNT(Transfer) > 5 WITHIN 100 blocks",
        "SUM(Transfer.amount) > 1000000 WITHIN 50 seconds",
    ])
    def test_parse_render_parse_stable(self, text):
        once = parse(text)
        twice = parse(render(once))
        assert once.body.to_dict() == twice.body.to_dict()
