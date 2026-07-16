"""Tests for Phase 10 expansion — coverage matrix, incident runbook, bounty (#702-#704)."""

from __future__ import annotations

from audit_core.models import Monitor, PayoutTiers
from audit_core.phases.p10_monitoring.automated_monitoring import (
    _default_diff_triggers,
    _derive_monitors,
    _is_unmonitorable_offchain,
    _parse_usd,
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


def test_derive_payout_tiers_critical_band_nondegenerate_large_tvl():
    # #1738: for TVL ≳ $50M the critical band must be a real range (low < high),
    # not the degenerate $X–$X point the old max(min(...), high_v) produced once
    # high_v exceeded the $1M cap.
    scope = {"target": {"tvl": "$100,000,000"}}
    tiers = derive_payout_tiers(scope, {})
    low_s, high_s = tiers.critical.split("–")
    low = int(low_s.replace("$", "").replace(",", ""))
    high = int(high_s.replace("$", "").replace(",", ""))
    assert low < high  # non-degenerate critical band
    # And the $1M cap still binds at the low end (TVL ≤ $10M) — regression guard
    # for the existing cap semantics.
    small = derive_payout_tiers({"target": {"tvl": "$10,000,000"}}, {})
    assert "$1,000,000" in small.critical


# ── #1743 — _parse_usd magnitude suffixes ──────────────────────────────


def test_parse_usd_magnitude_suffixes():
    # #1743: k/m/b/t suffixes (case-insensitive) scale the parsed value; without
    # this "$10M" parsed as 10 and TVL scaling collapsed to the floor.
    assert _parse_usd("$10M") == 10_000_000
    assert _parse_usd("$2.5B") == 2_500_000_000
    assert _parse_usd("$500k") == 500_000
    assert _parse_usd("1T") == 1_000_000_000_000
    # Plain / comma-grouped numbers keep their existing behaviour.
    assert _parse_usd("$10,000,000") == 10_000_000
    assert _parse_usd("5000000") == 5_000_000
    # No numeric run → None (garbage input).
    assert _parse_usd("N/A") is None


def test_parse_usd_suffix_only_at_word_boundary():
    # #1743 hardening: a k/m/b/t glued to a word is NOT a magnitude suffix, so a
    # token like "5MATIC" reads as the bare number rather than 5e6. A real suffix
    # followed by end/space/non-letter still scales.
    assert _parse_usd("5MATIC") == 5          # "M" belongs to MATIC, not millions
    assert _parse_usd("100block") == 100      # "b" belongs to block, not billions
    assert _parse_usd("$10M TVL") == 10_000_000   # real suffix before a space
    assert _parse_usd("2.5b") == 2_500_000_000    # real suffix at end


def test_parse_usd_suffix_scales_payout_tiers():
    # #1743 end-to-end: a suffixed TVL string now scales tiers off the true
    # magnitude ($100M) instead of the floor.
    tiers = derive_payout_tiers({"target": {"tvl": "$100M"}}, {})
    assert tiers != _STATIC_PAYOUT_DEFAULTS
    assert "$2,000,000" in tiers.critical  # high_v = 100M * 0.02


# ── #1741 — null trustLevel must not crash 10A ─────────────────────────


def test_derive_monitors_handles_null_trustlevel():
    # #1741: an actor with explicit trustLevel: None (JSON null) and falsy powers
    # must not crash — dict.get's default applies only to missing keys, so
    # a.get("trustLevel", "") returned None and None.lower() raised AttributeError.
    actors = {"actors": [{"name": "x", "trustLevel": None, "powers": []}]}
    monitors = _derive_monitors(actors, {}, {}, {})
    # Non-privileged actor → no privileged-action monitor derived for it.
    assert all(m.owner != "x" for m in monitors)


def test_build_escalation_tree_handles_null_trustlevel():
    # #1741: same null-trustLevel actor must not crash escalation-tree derivation.
    actors = {"actors": [{"name": "x", "trustLevel": None, "powers": None}]}
    chain = build_escalation_tree(actors)
    assert chain[:2] == ["on-call", "security-lead"]


def test_run_monitoring_setup_survives_null_trustlevel(tmp_path):
    # #1741: the full 10A run must not abort on an actor with trustLevel: null.
    actors = {"actors": [{"name": "x", "trustLevel": None, "powers": None}]}
    mon = run_monitoring_setup(tmp_path, actors=actors)
    assert mon.incidentResponse.escalationTree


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
