"""monitor_compile — lower a monitoring pattern to Forta / Defender / Tenderly (#2114)."""

from __future__ import annotations

import pytest

from audit_core.monitor_compile import (
    BACKENDS,
    compile_all,
    compile_defender,
    compile_forta,
    compile_pattern,
    compile_tenderly,
    is_temporal,
)
from audit_core.monitor_dsl import EventPattern, agg, c, correlate, event, parse, seq


def _single() -> EventPattern:
    return EventPattern("big_transfer", event("Transfer", c("amount", ">", 1000000)),
                        severity="high", provenance={"invariant": "INV-1"})


def _sandwich() -> EventPattern:
    return EventPattern(
        "oracle_sandwich",
        correlate(seq(event("Borrow"), event("OracleUpdate"), event("Liquidate"), within=1), "victim"),
        provenance={"finding": "F-7"},
    )


class TestIsTemporal:
    def test_single_event_not_temporal(self):
        assert not is_temporal(_single())

    def test_sequence_is_temporal(self):
        assert is_temporal(_sandwich())

    def test_windowed_aggregate_is_temporal(self):
        p = EventPattern("spike", agg("Transfer", "count", ">", 5, within=100))
        assert is_temporal(p)


class TestForta:
    def test_manifest_fields(self):
        m = compile_forta(_single(), chain_ids=(1, 10))
        assert m.backend == "forta"
        assert m.config["chainIds"] == [1, 10]
        assert m.config["finding"]["alertId"] == "BIG_TRANSFER"
        assert m.config["finding"]["severity"] == "high"

    def test_trigger_condition(self):
        m = compile_forta(_single())
        assert m.config["triggers"] == [{"event": "Transfer", "condition": "amount > 1000000"}]

    def test_provenance_in_metadata(self):
        m = compile_forta(_single())
        assert m.config["finding"]["metadata"] == {"invariant": "INV-1"}

    def test_temporal_emits_handler(self):
        m = compile_forta(_sandwich())
        assert m.handler
        assert "handleTransaction" in m.handler or "onEvent" in m.handler
        assert any("multi-event" in n for n in m.notes)


class TestDefender:
    def test_sentinel_shape(self):
        m = compile_defender(_single(), network="mainnet", addresses=("0xabc",))
        assert m.config["type"] == "BLOCK"
        assert m.config["addresses"] == ["0xabc"]
        assert m.config["eventConditions"][0]["eventSignature"] == "Transfer"

    def test_temporal_sets_autotask(self):
        m = compile_defender(_sandwich())
        assert m.config.get("autotaskCondition") is True
        assert m.handler

    def test_window_seconds_from_blocks(self):
        p = EventPattern("spike", agg("Transfer", "count", ">", 5, within=(10, "blocks")))
        m = compile_defender(p)
        assert m.config["alertThreshold"]["windowSeconds"] == 120  # 10 blocks * 12s


class TestTenderly:
    def test_web3action_shape(self):
        m = compile_tenderly(_single(), network="1")
        action = m.config["action"]
        assert action["trigger"]["type"] == "transaction"
        assert action["trigger"]["transaction"]["filters"][0]["eventEmitted"] == "Transfer"
        assert action["execution"]["function"] == "big_transfer"

    def test_provenance(self):
        m = compile_tenderly(_sandwich())
        assert m.config["provenance"] == {"finding": "F-7"}


class TestDispatch:
    def test_compile_pattern_dispatch(self):
        for backend in BACKENDS:
            m = compile_pattern(_single(), backend)
            assert m.backend == backend

    def test_unknown_backend(self):
        with pytest.raises(ValueError):
            compile_pattern(_single(), "datadog")

    def test_deployable_reflects_env(self, monkeypatch):
        monkeypatch.delenv("FORTA_KEY_ID", raising=False)
        assert compile_forta(_single()).deployable is False
        monkeypatch.setenv("FORTA_KEY_ID", "xyz")
        assert compile_forta(_single()).deployable is True


class TestCompileAll:
    def test_producer_artifact(self):
        patterns = [_single(), _sandwich()]
        art = compile_all(patterns, "forta")
        assert art["backend"] == "forta"
        assert art["summary"]["count"] == 2
        assert art["summary"]["stateful"] == 1  # only the sandwich needs a handler

    def test_aggregate_pattern_compiles(self):
        p = parse("SUM(Transfer.amount) > 1000000 WITHIN 50 blocks", name="drain")
        m = compile_forta(p)
        conds = [t["condition"] for t in m.config["triggers"]]
        assert any("sum(amount) > 1000000" in cnd for cnd in conds)
