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


def test_string_scope_fields_rejected_not_iterated(tmp_path):
    # A scope.json whose inScope/assumptions/outOfScope are bare strings was
    # iterated character-by-character, so "src/Vault.sol" signed off as 13
    # single-character in-scope entries and "test/" as four out-of-scope acks —
    # a sign-off record the client cannot read as a boundary at all. (#2838)
    scope = {
        "inScope": "src/Vault.sol",
        "assumptions": "admin trusted",
        "outOfScope": "test/",
    }
    so = run_manual_scoping(tmp_path, scope)
    assert so.agreedInScope == []
    assert so.assumptions == []
    assert so.outOfScopeAcknowledgements == []


def test_string_levers_rejected_not_iterated(tmp_path):
    # Same character-splitting hazard on the manual 0C.2 levers, which the CLI /
    # MCP hand through as raw parsed JSON: a string instead of a list must not
    # become a per-character agreed scope. A malformed override falls back to
    # the auto-derived scope rather than silently agreeing to nothing. (#2838)
    so = run_manual_scoping(
        tmp_path, {"inScope": ["src/A.sol"]},
        agreed_in_scope="only-this.sol",
        assumptions="oracle is honest",
        out_of_scope_acks="test/",
    )
    assert so.agreedInScope == ["src/A.sol"]
    assert so.assumptions == []
    assert so.outOfScopeAcknowledgements == []


def test_explicit_empty_agreed_scope_is_honoured(tmp_path):
    # An explicit empty list is a decision ("nothing is in scope"), not a
    # missing value, so it must not fall back to the auto-derived scope. (#2838)
    so = run_manual_scoping(tmp_path, {"inScope": ["src/A.sol"]}, agreed_in_scope=[])
    assert so.agreedInScope == []


def test_non_dict_scope_and_conflicts_degrade(tmp_path):
    # `scope or {}` only rescued falsy values, so a scope.json (or a
    # scope-conflicts.json) holding a top-level JSON array — which the CLI and
    # MCP loaders json.loads through unchecked — raised AttributeError out of
    # the phase instead of degrading the way sibling 0B does. (#2841)
    so = run_manual_scoping(tmp_path, ["src/A.sol"], conflicts=["nope"])
    assert so.agreedInScope == []
    assert so.outOfScopeAcknowledgements == []
    so_str = run_manual_scoping(tmp_path, "src/A.sol")
    assert so_str.agreedInScope == []


def test_non_dict_target_and_engagement_degrade(tmp_path):
    # `target` written as a bare commit string (rather than an object) is truthy,
    # so `scope.get("target", {}) or {}` handed a str to `.get` and crashed the
    # sign-off; the same for a string `engagement`. (#2841)
    scope = {"target": "0xdeadbeef", "engagement": "Acme"}
    so = run_manual_scoping(tmp_path, scope, auditor="alice")
    assert so.commit == ""
    assert so.client == ""
    assert so.signed is False


def test_excluded_dependency_without_name_uses_path(tmp_path):
    # An excluded dependency declared by path only (a hand-written or
    # SBOM-derived entry) reduced to an empty item and was silently dropped, so
    # the client signed off without acknowledging a dependency the
    # reconciliation explicitly recommended excluding. (#3057)
    conflicts = {"dependencyReconciliation": [
        {"name": "", "path": "lib/solmate", "recommendation": "exclude",
         "reason": ""},
    ]}
    so = run_manual_scoping(tmp_path, {}, conflicts=conflicts)
    acks = {a.item: a.reason for a in so.outOfScopeAcknowledgements}
    assert "lib/solmate" in acks
    # A present-but-empty reason must still carry the default justification.
    assert acks["lib/solmate"] == "dependency excluded from scope"
