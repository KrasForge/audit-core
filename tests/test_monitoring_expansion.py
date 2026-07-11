"""Tests for Phase 10 expansion — coverage matrix, incident runbook, bounty (#702-#704)."""

from __future__ import annotations

from audit_core.models import Monitor, PayoutTiers
from audit_core.phases.p10_monitoring.automated_monitoring import (
    _default_diff_triggers,
    _derive_monitors,
    _is_unmonitorable_offchain,
    build_escalation_tree,
    build_invariant_coverage,
    derive_payout_tiers,
    detect_pause_paths,
    run_monitoring_setup,
)

# ── Feature A — invariant → monitor coverage matrix ────────────────────


def test_coverage_buckets_and_counts():
    invariants = {
        "accounting": [
            {"id": "INV-A", "description": "totalAssets == sum(balances)"},
            {"description": "totalSupply() <= cap"},
        ],
        "authorization": [
            {"description": "governance vote must be disclosed in documentation"},
        ],
    }
    # Two invariant-type monitors were derived (one per on-chain invariant slot).
    monitors = [
        Monitor(id="M001", type="invariant"),
        Monitor(id="M002", type="invariant"),
    ]
    cov = build_invariant_coverage(invariants, monitors)

    assert cov.total == 3
    by_id = {e.invariantId: e for e in cov.entries}
    assert by_id["INV-A"].status == "monitored"
    assert by_id["INV-A"].monitorId == "M001"
    assert by_id["INV-A"].bucket == "accounting"

    # The off-chain governance/documentation invariant is unmonitorable.
    off = [e for e in cov.entries if e.status == "unmonitorable-offchain"]
    assert len(off) == 1
    assert cov.unmonitorableOffchain == 1

    # Monitored count matches derived invariant monitors covering on-chain entries.
    assert cov.monitored == 2
    assert cov.monitored + cov.unmonitored + cov.unmonitorableOffchain == cov.total


def test_onchain_invariant_with_process_or_audit_word_is_monitorable():
    # #1240: "process"/"audit"/"docs" occur in real on-chain invariant text and
    # must not misclassify it as unmonitorable-offchain.
    assert _is_unmonitorable_offchain("deposits processed in order") is False
    assert _is_unmonitorable_offchain(
        "audited reserve must cover liabilities") is False
    # A genuine off-chain concern still classifies as unmonitorable.
    assert _is_unmonitorable_offchain(
        "governance vote must be disclosed in documentation") is True


def test_derive_monitors_skips_unmonitorable_invariants():
    # #1247: no on-chain watcher is emitted for an unmonitorable-offchain
    # invariant, and coverage stays consistent with the emitted monitors.
    invariants = {
        "accounting": [{"id": "INV-1", "description": "totalAssets == sum(bal)"}],
        "authorization": [
            {"id": "INV-2",
             "description": "governance vote disclosed in documentation"},
        ],
    }
    monitors = _derive_monitors({}, {}, invariants, {})
    inv_mons = [m for m in monitors if m.type == "invariant"]
    assert len(inv_mons) == 1  # only the monitorable one
    assert "totalAssets" in inv_mons[0].trigger

    cov = build_invariant_coverage(invariants, monitors)
    by_id = {e.invariantId: e for e in cov.entries}
    assert by_id["INV-1"].status == "monitored"
    assert by_id["INV-1"].monitorId == inv_mons[0].id
    assert by_id["INV-2"].status == "unmonitorable-offchain"


def test_default_diff_triggers_rescope_on_upgrade_and_dependency():
    # #1248: doc 10.3.2 maps upgrade-model change and dependency bump to re-scope.
    by_trigger = {t.trigger: t for t in _default_diff_triggers()}
    assert by_trigger["upgrade"].action == "re-scope"
    assert by_trigger["dependency-bump"].action == "re-scope"


def test_coverage_unmonitored_when_cap_exceeds_monitors():
    invariants = {
        "accounting": [
            {"description": "a == b"},
            {"description": "c == d"},
        ],
    }
    monitors = [Monitor(id="M001", type="invariant")]  # only one derived
    cov = build_invariant_coverage(invariants, monitors)
    statuses = [e.status for e in cov.entries]
    assert statuses.count("monitored") == 1
    assert statuses.count("unmonitored") == 1


# ── Feature B — incident-response runbook ──────────────────────────────


def test_build_escalation_tree_from_actors():
    actors = {"actors": [
        {"name": "keeper-bot", "trustLevel": "trusted", "powers": ["poke"]},
        {"name": "security-council", "trustLevel": "privileged", "powers": ["pause"]},
        {"name": "protocol-multisig", "trustLevel": "owner", "powers": ["upgrade"]},
        {"name": "random-user", "trustLevel": "untrusted", "powers": []},
    ]}
    chain = build_escalation_tree(actors)
    assert chain[0] == "on-call"
    assert chain[1] == "security-lead"
    # Privileged roles ordered low → high trust; multisig last.
    assert chain[-1] == "protocol-multisig"
    assert chain.index("keeper-bot") < chain.index("security-council")
    assert chain.index("security-council") < chain.index("protocol-multisig")
    assert "random-user" not in chain


def test_build_escalation_tree_empty_fallback():
    assert build_escalation_tree({}) == ["on-call", "security-lead", "protocol-multisig"]
    assert build_escalation_tree({"actors": []}) == [
        "on-call", "security-lead", "protocol-multisig",
    ]


def test_detect_pause_paths_true(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "contract Vault is Pausable {\n"
        "    function withdraw() external whenNotPaused {}\n"
        "}\n"
    )
    exists, paths = detect_pause_paths(tmp_path, {})
    assert exists is True
    assert "src/Vault.sol" in paths


def test_detect_pause_paths_false_empty(tmp_path):
    exists, paths = detect_pause_paths(tmp_path, {})
    assert exists is False
    assert paths == []


def test_detect_pause_paths_honors_remediation(tmp_path):
    remediation = {"operationalReadiness": {"emergencyProcedures": "call pause() via multisig"}}
    exists, paths = detect_pause_paths(tmp_path, remediation)
    assert exists is True
    assert any("emergencyProcedures" in p for p in paths)


# ── Feature C — bug-bounty payout tiers ────────────────────────────────


_STATIC_PAYOUT_DEFAULTS = PayoutTiers(
    critical="$100k+", high="$25k–$100k", medium="$5k–$25k", low="$1k–$5k",
)


def test_derive_payout_tiers_scales_from_target_tvl():
    # #1238: TVL lives at scope.target.tvl (the real source p6 reads), not a
    # top-level scope.tvl — the old lookup never resolved against ScopeArtefact,
    # leaving tiers permanently at the static defaults.
    scope = {"target": {"repository": "acme/vault", "tvl": "$10,000,000"}}
    tiers = derive_payout_tiers(scope, {})
    assert isinstance(tiers, PayoutTiers)
    # 10% of $10M TVL, capped at $1,000,000.
    assert "$1,000,000" in tiers.critical
    # Scaled tiers must differ from the static default set.
    assert tiers != _STATIC_PAYOUT_DEFAULTS


def test_derive_payout_tiers_scales_from_chain_tvl():
    # #1238: per-chain value-at-risk under scope.chains[].tvl is summed across
    # the in-scope chains (a real ScopeArtefact field).
    scope = {"chains": [
        {"name": "ethereum", "chainId": 1, "tvl": "$6,000,000"},
        {"name": "arbitrum", "chainId": 42161, "tvl": "$4,000,000"},
    ]}
    tiers = derive_payout_tiers(scope, {})
    # $6M + $4M = $10M summed; 10% capped at $1,000,000.
    assert "$1,000,000" in tiers.critical
    assert tiers != _STATIC_PAYOUT_DEFAULTS


def test_derive_payout_tiers_unknown_defaults():
    # A realistic ScopeArtefact carrying no TVL anywhere degrades to the static
    # defaults rather than scaling off a phantom value.
    scope = {"target": {"repository": "acme/vault", "commit": "abc"},
             "chains": [{"name": "ethereum", "chainId": 1}]}
    assert derive_payout_tiers(scope, {}) == _STATIC_PAYOUT_DEFAULTS
    assert derive_payout_tiers({}, {}) == _STATIC_PAYOUT_DEFAULTS


# ── integration ────────────────────────────────────────────────────────


def test_run_monitoring_setup_populates_expansions(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault is Pausable {}\n")

    actors = {"actors": [
        {"name": "Owner", "trustLevel": "privileged", "powers": ["pause"]},
    ]}
    invariants = {"accounting": [{"description": "totalAssets == sum(balances)"}]}
    scope = {"tvl": "5000000", "scope": {"inScope": ["src/Vault.sol"]}}

    mon = run_monitoring_setup(
        tmp_path,
        actors=actors,
        invariants=invariants,
        scope=scope,
    )
    assert mon.invariantCoverage.total > 0
    assert mon.incidentResponse.escalationTree
    assert mon.incidentResponse.pausePathExists is True
    assert "src/Vault.sol" in mon.incidentResponse.pausePaths
    assert mon.bugBounty.payoutTiers.critical
