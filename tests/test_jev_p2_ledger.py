"""Row 2.29 (#3871): the assumption-ledger columns as typed Choices."""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.models import AssumptionLivenessInput
from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
    analyze_assumption_liveness,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

# The statements behind #982, #1834, #2521 and #2522: each one a keyword
# ladder misread at least once.
STATEMENTS = [
    "Settlement compares block.timestamp against the auction end",      # 982
    "The deadline for claims is set by the owner at deployment",          # 1834
    "Users lock tokens for 4 years; the owner sets the multiplier",       # 2521
    "New blocks are produced every 12 seconds on mainnet",               # 2522
]
TRUTH = {
    STATEMENTS[0]: "ux-degradation",
    STATEMENTS[1]: "operational-friction",
    STATEMENTS[2]: "operational-friction",
    STATEMENTS[3]: "ux-degradation",
}


def _inp() -> AssumptionLivenessInput:
    return AssumptionLivenessInput(environmentAssumptions=list(STATEMENTS))


def _rule(name, q, state):
    if name == "impactClass":
        return (TRUTH[state["assumption"]], 0.9)
    if name == "recoverability":
        return ("permissionless-recovery", 0.85)
    return None  # every other column unsure: the ladder stands


def test_ledger_keyless_unchanged(keyless, tmp_path):
    rep = analyze_assumption_liveness(_inp(), output_dir=tmp_path / "p2_threat_modeling")
    assert "jev" not in json.dumps(rep.to_dict())


def test_ledger_columns_classified_without_a_new_keyword(keyed, tmp_path, monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV)
    plain = analyze_assumption_liveness(_inp()).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    keyed(_rule)
    out = tmp_path / "p2_threat_modeling"
    rep = analyze_assumption_liveness(_inp(), output_dir=out).to_dict()
    for row, before in zip(rep["ledger"], plain["ledger"], strict=True):
        assert row["impactClass"] == TRUTH[row["statement"]]
        assert row["jev"]["impactClass"]["heuristicValue"] == before["impactClass"]
        # An unsure column keeps its ladder value.
        assert row["owner"] == before["owner"]
        # The derived flag follows the column it is derived from.
        assert row["permissionlessRecovery"] is True
    _ids_resolve(rep, tmp_path)
