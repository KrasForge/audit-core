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


def test_signed_requires_the_whole_record(tmp_path):
    # Rewritten for #3123: this used to assert that a client + an auditor name
    # alone satisfied the gate, which is exactly the defect — a commit-less,
    # undated sign-off over an empty scope is not a sign-off.
    scope = {
        "engagement": {"client": "Acme"},
        "target": {"commit": "deadbeef"},
        "inScope": ["src/A.sol"],
    }
    signed = run_manual_scoping(tmp_path, scope, auditor="alice", date="2026-07-08")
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


def test_empty_record_is_not_signed(tmp_path):
    # The gate only required a client and an auditor name, so a record with no
    # audited commit, no date and nothing agreed in scope was emitted as
    # `signed: true` — the artefact asserted a client sign-off over an empty
    # surface at an unspecified revision, and `signed` is what a reader trusts
    # to mean the boundary was actually agreed and frozen. (#3123)
    scope = {"engagement": {"client": "Acme"}}
    so = run_manual_scoping(tmp_path, scope, auditor="alice")
    assert so.commit == ""
    assert so.date == ""
    assert so.agreedInScope == []
    assert so.signed is False


def test_each_missing_gate_field_blocks_the_signature(tmp_path):
    # Every field in the gate must be load-bearing on its own — in particular
    # the commit, which is what freezes the reviewed surface. (#3123)
    scope = {
        "engagement": {"client": "Acme"},
        "target": {"commit": "deadbeef"},
        "inScope": ["src/A.sol"],
    }
    full = {"scope": scope, "auditor": "alice", "date": "2026-07-08"}
    assert run_manual_scoping(tmp_path, **full).signed is True

    no_commit = {**full, "scope": {**scope, "target": {}}}
    assert run_manual_scoping(tmp_path, **no_commit).signed is False
    no_date = {**full, "date": ""}
    assert run_manual_scoping(tmp_path, **no_date).signed is False
    no_auditor = {**full, "auditor": ""}
    assert run_manual_scoping(tmp_path, **no_auditor).signed is False
    no_client = {**full, "scope": {**scope, "engagement": {}}}
    assert run_manual_scoping(tmp_path, **no_client).signed is False
    no_scope = {**full, "agreed_in_scope": []}
    assert run_manual_scoping(tmp_path, **no_scope).signed is False


def test_raw_summary_is_digest_not_json(tmp_path):
    # The raw/ digest was a byte-identical re-serialisation of the canonical
    # scope-signoff.json, wasting the one slot meant to hold the human-readable
    # view and contradicting the convention the 0B sibling pins. (#3081)
    scope = {
        "engagement": {"client": "Acme"},
        "target": {"commit": "deadbeef"},
        "inScope": ["src/A.sol"],
        "outOfScope": ["test/"],
        "assumptions": ["admin is trusted"],
    }
    so = run_manual_scoping(
        tmp_path, scope, auditor="alice", date="2026-07-08", output_dir=tmp_path,
    )
    summary = (tmp_path / "raw" / "scope-signoff-summary.txt").read_text()
    assert summary.startswith("Phase 0C")
    assert not summary.lstrip().startswith("{")
    assert summary != json.dumps(so.to_dict(), indent=2)
    # It carries the record an auditor reads back: who/when/what commit, the
    # verdict, the counts, and the acknowledged carve-outs with their reasons.
    for fragment in (
        "Acme", "alice", "2026-07-08", "deadbeef", "signed   : yes",
        "src/A.sol", "test/", "declared out-of-scope in scope.json",
        "admin is trusted",
    ):
        assert fragment in summary


def test_raw_summary_names_the_missing_gate_fields(tmp_path):
    # An unsigned record has to explain itself: ScopeSignoff carries no notes
    # field, so the raw/ digest is where the blanks that blocked the gate are
    # surfaced instead of leaving `signed: false` unexplained. (#3123)
    run_manual_scoping(
        tmp_path, {"engagement": {"client": "Acme"}}, auditor="alice",
        output_dir=tmp_path,
    )
    summary = (tmp_path / "raw" / "scope-signoff-summary.txt").read_text()
    assert "signed   : no" in summary
    assert "missing: date, commit, agreedInScope" in summary


def test_raw_summary_survives_a_malformed_scope(tmp_path):
    # Graceful degradation: the digest is rendered from the assembled record,
    # so a top-level-array scope.json must still produce a readable raw/ file
    # rather than raising out of the phase. (#3081)
    run_manual_scoping(tmp_path, ["src/A.sol"], output_dir=tmp_path)
    summary = (tmp_path / "raw" / "scope-signoff-summary.txt").read_text()
    assert summary.startswith("Phase 0C")
    assert "client   : (unspecified)" in summary


def test_out_of_scope_acks_accept_dicts_and_bare_strings_and_dedupe(tmp_path):
    # `out_of_scope_acks` is the only way a caller supplies explicit
    # acknowledgements, and none of its behaviour was pinned: a regression that
    # dropped the bare-string branch, the empty-item guard, or the `_add_ack`
    # dedupe would ship a sign-off silently missing carve-outs the auditor
    # supplied. (#2926)
    so = run_manual_scoping(
        tmp_path, {},
        out_of_scope_acks=[
            {"item": "lib/solmate", "reason": "vendored dependency"},
            "test/",                       # bare string — item only
            {"item": "lib/solmate"},       # duplicate — collapses
            {"item": "", "reason": "no item"},   # unnameable — dropped
            {"reason": "still no item"},
            123,                           # non-str, non-dict — dropped
        ],
    )
    acks = {a.item: a.reason for a in so.outOfScopeAcknowledgements}
    assert set(acks) == {"lib/solmate", "test/"}
    assert acks["lib/solmate"] == "vendored dependency"  # first wins
    assert len(so.outOfScopeAcknowledgements) == 2


def test_out_of_scope_acks_merge_with_the_scope_derived_ones(tmp_path):
    # Explicit acknowledgements add to — rather than replace — the ones derived
    # from scope.outOfScope, and a restatement of the same item collapses. (#2926)
    scope = {"outOfScope": ["test/", "script/"]}
    so = run_manual_scoping(
        tmp_path, scope,
        out_of_scope_acks=[{"item": "test/", "reason": "restated"}, "lib/"],
    )
    items = [a.item for a in so.outOfScopeAcknowledgements]
    assert sorted(items) == ["lib/", "script/", "test/"]
    assert len(items) == len(set(items))
