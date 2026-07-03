"""Detector test: unbounded iteration / gas exhaustion (#119)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.unbounded_iteration import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = '''
pub fn query_all(deps: Deps) -> StdResult<Vec<Entry>> {
    BALANCES
        .range(deps.storage, None, None, Order::Ascending)
        .map(|item| item.map(|(k, v)| Entry { k, v }))
        .collect()
}
'''

GOOD = '''
pub fn query_page(deps: Deps, start_after: Option<Addr>, limit: usize) -> StdResult<Vec<Entry>> {
    BALANCES
        .range(deps.storage, start.as_deref(), None, Order::Ascending)
        .take(limit)
        .map(|item| item.map(|(k, v)| Entry { k, v }))
        .collect()
}
'''

NO_RANGE = '''
pub fn query_one(deps: Deps, addr: Addr) -> StdResult<Entry> {
    BALANCES.load(deps.storage, &addr)
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_unbounded_range():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "unbounded-iteration"


def test_quiet_with_take_limit():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_without_range():
    assert DETECTOR.run(_ctx(NO_RANGE)) == []
