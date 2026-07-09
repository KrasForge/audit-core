"""Tests for Phase 0C — Manual Scoping Sign-Off (#541)."""

from __future__ import annotations

import json

from audit_core.models import ScopeSignoff
from audit_core.phases.p0_scoping.manual_scoping import run_manual_scoping


def test_defaults_from_scope(tmp_path):
    scope = {
        "inScope": ["src/A.sol", "src/B.sol"],
        "target": {"commit": "deadbeef"},
        "engagement": {"client": "Acme"},
        "assumptions": ["admin is trusted"],
        "outOfScope": ["test/"],
    }
    so = run_manual_scoping(tmp_path, scope, auditor="alice", date="2026-07-08")
    assert isinstance(so, ScopeSignoff)
    assert so.agreedInScope == ["src/A.sol", "src/B.sol"]
    assert so.commit == "deadbeef"
    assert so.client == "Acme"
    assert "admin is trusted" in so.assumptions
    assert any(a.item == "test/" for a in so.outOfScopeAcknowledgements)


def test_signed_requires_client_and_auditor(tmp_path):
    scope = {"engagement": {"client": "Acme"}}
    signed = run_manual_scoping(tmp_path, scope, auditor="alice")
    assert signed.signed is True
    unsigned = run_manual_scoping(tmp_path, {}, auditor="alice")
    assert unsigned.signed is False


def test_excluded_dependencies_acknowledged(tmp_path):
    conflicts = {"dependencyReconciliation": [
        {"name": "unused-dep", "recommendation": "exclude", "reason": "not imported"},
    ]}
    so = run_manual_scoping(tmp_path, {}, conflicts=conflicts)
    items = {a.item for a in so.outOfScopeAcknowledgements}
    assert "unused-dep" in items


def test_explicit_overrides(tmp_path):
    so = run_manual_scoping(
        tmp_path, {"inScope": ["x"]},
        agreed_in_scope=["only-this.sol"],
        commit="abc123",
        assumptions=["oracle is honest"],
    )
    assert so.agreedInScope == ["only-this.sol"]
    assert so.commit == "abc123"
    assert so.assumptions[0] == "oracle is honest"


def test_serialisable(tmp_path):
    so = run_manual_scoping(tmp_path, {})
    text = json.dumps(so.to_dict(), indent=2)
    parsed = json.loads(text)
    assert "agreedInScope" in parsed
    assert "outOfScopeAcknowledgements" in parsed
    assert "assumptions" in parsed
