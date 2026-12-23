"""Phase 5C — did the fuzz campaign's calls get past the first ``require``? (AUDIT-211)

An invariant campaign whose calls all revert reports no violation, because it
never left the initial state. ``forge`` prints that as a pass. This module reads
how many calls of each handler did *not* revert, flags a handler under
:data:`MIN_NON_REVERTING` as ``LOW_COVERAGE_HANDLER``, and fails a campaign that
is under the same floor as a whole.

Two counts are needed, because neither sees everything:

* ``kind.Invariant.metrics`` in ``forge test --json``: calls and reverts per
  target function. A handler that wraps the target in ``try``/``catch`` never
  reverts itself, so forge reports **zero** reverts for it however often the
  target refused the call. Every handler this package generates is of that kind.
* The handler's own counters, logged from ``afterInvariant`` as
  ``audit-core:calls:<Contract>.<function>`` and ``audit-core:reverts:…``. forge
  keeps the logs of a campaign's last run only, so this is a sample of one run.

The non-reverting rate is the product of both. The pure core takes the raw text
of a ``forge test`` run; nothing here runs a tool.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

LOW_COVERAGE_HANDLER = "LOW_COVERAGE_HANDLER"

#: ``AUDIT-INV-05``: under this share of non-reverting calls a handler explored
#: nothing worth reporting on.
MIN_NON_REVERTING = 0.05

PASS, PARTIAL, FAIL, NOT_MEASURED = "pass", "partial", "fail", "not-measured"

_LOG_RE = re.compile(
    r"audit-core:(?P<what>calls|reverts):(?P<handler>[\w$.]+):\s*(?P<n>\d+)")

#: Log prefix a line of ours carries, so a reader of ``decoded_logs`` can tell
#: bookkeeping from the test's own output.
LOG_PREFIX = "audit-core:"


@dataclass
class _Count:
    calls: int = 0
    reverts: int = 0
    inner_calls: int = 0
    inner_reverts: int = 0

    @property
    def rate(self) -> float:
        """Share of calls that neither reverted nor had the target revert."""
        outer = 1 - self.reverts / self.calls if self.calls else 1.0
        inner = 1 - self.inner_reverts / self.inner_calls if self.inner_calls else 1.0
        return max(0.0, outer * inner)

    @property
    def total(self) -> int:
        return self.calls or self.inner_calls


@dataclass
class Coverage:
    """Per-campaign counts: ``{suite id: {handler: count}}``, and its tests."""

    counts: dict[str, dict[str, _Count]] = field(default_factory=dict)
    tests: dict[str, set[str]] = field(default_factory=dict)

    def merge_missing(self, other: Coverage) -> None:
        """Take only the campaigns this one has not measured.

        The same suite can be run twice in one phase, by the baseline and by the
        campaign runner. Adding both would double the counts.
        """
        known = {_contract(s) for s in self.counts}
        for suite, handlers in other.counts.items():
            if _contract(suite) not in known:
                self.counts[suite] = handlers
                self.tests[suite] = other.tests.get(suite, set())


def _contract(suite: str) -> str:
    return suite.rsplit(":", 1)[-1]


def _add_logs(into: dict[str, _Count], lines: Iterable[str]) -> None:
    for line in lines:
        for m in _LOG_RE.finditer(str(line)):
            row = into.setdefault(m["handler"], _Count())
            if m["what"] == "calls":
                row.inner_calls += int(m["n"])
            else:
                row.inner_reverts += int(m["n"])


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def from_forge_json(raw: str) -> Coverage:
    """The counts in a ``forge test --json`` document. Never raises."""
    out = Coverage()
    try:
        data = json.loads(raw or "")
    except ValueError:
        return out
    for suite_id, suite in (data.items() if isinstance(data, dict) else ()):
        results = suite.get("test_results") if isinstance(suite, dict) else None
        for name, test in (results.items() if isinstance(results, dict) else ()):
            kind = test.get("kind") if isinstance(test, dict) else None
            campaign = kind.get("Invariant") if isinstance(kind, dict) else None
            if not isinstance(campaign, dict):
                continue
            rows = out.counts.setdefault(str(suite_id), {})
            out.tests.setdefault(str(suite_id), set()).add(str(name))
            metrics = campaign.get("metrics")
            for target, m in (metrics.items() if isinstance(metrics, dict) else ()):
                if not isinstance(m, dict):
                    continue
                row = rows.setdefault(str(target).rsplit(":", 1)[-1], _Count())
                row.calls += _int(m.get("calls"))
                row.reverts += _int(m.get("reverts"))
            logs = test.get("decoded_logs")
            _add_logs(rows, logs if isinstance(logs, list) else ())
            if not metrics and _int(campaign.get("calls")):
                # `show_metrics = false`: only the campaign total is reported.
                row = rows.setdefault("(all handlers)", _Count())
                row.calls += _int(campaign.get("calls"))
                row.reverts += _int(campaign.get("reverts"))
    return out


def from_forge_text(text: str, suite: str) -> Coverage:
    """The handler counters a plain ``forge test -vv`` run logged for *suite*."""
    rows: dict[str, _Count] = {}
    _add_logs(rows, (text or "").splitlines())
    return Coverage(counts={suite: rows} if rows else {})


def grade(coverage: Coverage) -> dict:
    """The ``handlerCoverage`` record of ``test-results.json``. Pure.

    ``fail`` when a whole campaign is under the floor: its passing invariants
    say nothing. ``partial`` when only some handlers are, which is ordinary for
    an owner-only function driven by an unprivileged actor, but still means that
    function was not fuzzed.
    """
    handlers: list[dict] = []
    vacuous: list[str] = []
    for suite, rows in sorted(coverage.counts.items()):
        measured = {h: c for h, c in rows.items() if c.total}
        for name, c in sorted(measured.items()):
            low = c.rate < MIN_NON_REVERTING
            handlers.append({
                "campaign": suite, "handler": name, "calls": c.total,
                "nonRevertingRate": round(c.rate, 4),
                "basis": "+".join(
                    (["forge-metrics"] if c.calls else [])
                    + (["handler-counters (last run)"] if c.inner_calls else [])),
                "flag": LOW_COVERAGE_HANDLER if low else "",
            })
        total = sum(c.total for c in measured.values())
        committed = sum(c.total * c.rate for c in measured.values())
        if total and committed / total < MIN_NON_REVERTING:
            vacuous.append(suite)
    low_rows = [h for h in handlers if h["flag"]]
    status = (NOT_MEASURED if not handlers else FAIL if vacuous
              else PARTIAL if low_rows else PASS)
    return {
        "status": status,
        "floor": MIN_NON_REVERTING,
        "handlers": handlers,
        "lowCoverage": [f"{h['campaign']}:{h['handler']}" for h in low_rows],
        "vacuousCampaigns": vacuous,
        "reason": _reason(status, low_rows, vacuous),
    }


def _reason(status: str, low: list[dict], vacuous: list[str]) -> str:
    if status == FAIL:
        return (
            f"{LOW_COVERAGE_HANDLER}: under {MIN_NON_REVERTING:.0%} of the calls in "
            f"{', '.join(vacuous)} did not revert, so its passing invariants were "
            f"never tested. Fund the actors, grant them the roles the entry points "
            f"need, or bound the inputs, then run test-results again")
    if status == PARTIAL:
        return (
            f"{LOW_COVERAGE_HANDLER}: {len(low)} handler(s) reverted on over "
            f"{1 - MIN_NON_REVERTING:.0%} of their calls, so what they drive was not "
            f"fuzzed: " + ", ".join(h["handler"] for h in low))
    if status == NOT_MEASURED:
        return ("no forge invariant campaign reported its calls. Echidna and Medusa "
                "result files carry no revert counts")
    return ""


def is_vacuous(record: Mapping, target: str) -> bool:
    """Whether the campaign *target* names failed as a whole."""
    return any(target in (s, _contract(s)) for s in record.get("vacuousCampaigns") or ())
