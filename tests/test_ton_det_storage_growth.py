"""Detector test: storage-growth (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ton.checks.storage_growth import DETECTOR
from audit_core.ton.detectors import DetectorContext
from tests.ton_golden import GOLDEN

_PAIR = GOLDEN["storage-growth"]


def _ctx(text: str, name: str = "main.tact") -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [(name, text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "storage-growth"
    assert f.severity == "medium"
    assert f.detector == "ton.storage-growth"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_func_dict_growth_with_no_cap():
    src = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    int key = in_msg_body~load_uint(256);
    cell registry = get_data();
    registry~udict_set(256, key, in_msg_body);
    set_data(registry);
}
"""
    assert DETECTOR.run(_ctx(src, "main.fc"))


def test_quiet_on_get_method_since_it_cannot_persist():
    src = """
_ query(int key) method_id {
    cell registry = get_data();
    registry~udict_set(256, key, begin_cell().end_cell());
    return registry;
}
"""
    assert DETECTOR.run(_ctx(src, "main.fc")) == []
