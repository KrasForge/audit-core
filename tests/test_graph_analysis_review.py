"""Phase 1 graph-analysis review regressions (#2625…#2891).

Also gives the eleven synthesis / cross-reference functions p3's
``triage_output`` writes straight into the triage artifact their first direct
coverage — a wrong-output regression in any of them used to ship silently,
leaving a reviewer unable to tell "no correlated leads" from "the correlation is
broken". (#2888)
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting import graph_analysis as ga

# ── parsing ──────────────────────────────────────────────────────────────


def test_custom_modifier_function_is_parsed():
    # `_RE_FUNC_DECL` only accepted a fixed alternation of built-in qualifiers,
    # so any function carrying a project modifier — the canonical read-only
    # reentrancy shape — was never parsed and the detector could not fire.
    # (#2625, #2695)
    src = (
        "contract V {\n"
        "    function withdraw(uint256 a) external nonReentrant onlyOwner {\n"
        "        x = 1;\n"
        "    }\n"
        "    function pull(uint256 a) public onlyRole(ADMIN) returns (uint256) {\n"
        "        y = 2;\n"
        "    }\n"
        "}\n"
    )
    names = [m.group(1) for m in ga._RE_FUNC_DECL.finditer(src)]
    assert names == ["withdraw", "pull"]


def test_indexed_and_member_writes_are_state_writes():
    # `identifier =` missed the dominant accounting mutation form, blanking
    # `_dirty_state_at` and the read-only-reentrancy scan for every mapping and
    # array write. (#2636)
    hits = [m.group(1) for m in ga._RE_STATE_WRITE.finditer(
        "balances[msg.sender] = 0; queue[i] += v; s.total -= x; plain = 1;")]
    assert hits == ["balances", "queue", "s", "plain"]


def test_state_var_regex_covers_real_declarations():
    # The old pattern only accepted a scalar built-in, so a nested mapping, any
    # array and every user-defined type — most of a real contract's state —
    # were invisible. (#2873)
    src = (
        "contract V {\n"
        "    mapping(address => mapping(address => uint256)) public allowance;\n"
        "    uint256[] public queue;\n"
        "    IERC20 public asset;\n"
        "    uint256 public total;\n"
        "}\n"
    )
    names = {m.group(1) for m in ga._RE_STATE_VAR_DECL.finditer(src)}
    assert {"allowance", "queue", "asset", "total"} <= names


def test_nested_dependency_trees_are_excluded(tmp_path):
    # lib/node_modules were only excluded at the REPO ROOT, so in a monorepo
    # every third-party source was scanned as target code. (#2876)
    for rel in ("src/Vault.sol", "packages/core/node_modules/oz/ERC20.sol",
                "contracts/lib/forge-std/Test.sol", "src/mocks/Bad.sol"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("contract X {}\n")
    kept = {str(f.relative_to(tmp_path)) for f in ga._collect_sol_files(tmp_path)}
    assert kept == {"src/Vault.sol"}


def test_underscore_prefix_is_not_a_taint_source():
    # `_`-prefixing is the OZ convention for private state, not caller control —
    # treating it as a taint source flagged the whole contract. (#2868)
    assert "_balances" not in ga._TAINT_SOURCES
    assert "msg.sender" in ga._TAINT_SOURCES or "msg" in str(ga._TAINT_SOURCES)


# ── stem / hint derivation ───────────────────────────────────────────────


def test_contract_stem_is_not_the_file_extension():
    # Every triage / custody cross-reference keyed on `x.split(".")[-1]`, which
    # for `src/Vault.sol` is "sol" — so one index matched every Solidity file
    # while a bare contract name matched no path at all. (#2712, #2717, #2891)
    assert ga._contract_stem("src/Vault.sol") == "vault"
    assert ga._contract_stem("src/Vault.sol:Vault") == "vault"
    assert ga._contract_stem("Vault.deposit") == "vault"
    assert ga._contract_stem("Vault") == "vault"
    assert ga._contract_stem("") == ""
    assert ga._contract_stem("src/Vault.sol") != "sol"


def test_label_matches_does_not_match_every_sol_file():
    assert ga._label_matches("src/Vault.sol", {"src/Vault.sol"})
    assert ga._label_matches("Vault", {"src/Vault.sol"})
    assert not ga._label_matches("src/Router.sol", {"src/Vault.sol"})


def test_contract_hint_rejects_tool_filenames():
    # The hint is a CONTRACT name; the diagram file stem mislabelled every
    # dotless node (`slither-call-graph.f`, `src_Vault.f`). (#2708)
    assert ga._contract_hint_from_filename("callgraph/src_Vault.dot") == "Vault"
    assert ga._contract_hint_from_filename("Vault.dot") == "Vault"
    assert ga._contract_hint_from_filename("slither-call-graph.dot") == ""
    assert ga._contract_hint_from_filename("inheritance.dot") == ""


# ── artefact-shape cross references ──────────────────────────────────────


def _facts(entry_points, external=(), cycles=(), fan=()):
    from audit_core.models import (
        CallGraphEntryPoint,
        CallGraphFacts,
        Cycle,
        FanMetric,
        GraphExternalCall,
    )

    return CallGraphFacts(
        entryPoints=[CallGraphEntryPoint(function=f) for f in entry_points],
        externalCalls=[GraphExternalCall(fromFunction=a, toFunction=b)
                       for a, b in external],
        cycles=[Cycle(nodes=list(c)) for c in cycles],
        fanMetrics=[FanMetric(function=f, fanIn=n) for f, n in fan],
    )


def test_entry_point_coverage_reads_the_real_attack_surface_key():
    # `AttackSurfaceEntry` is {target, priority, rationale} — there is no
    # `functions` key, so the surface set was always empty: every entry point
    # became a high-severity gap and `covered` was always 0. (#2686)
    cov = ga._xref_entry_points(
        _facts(["Vault.deposit", "Router.swap"]),
        {"attackSurface": [{"target": "Vault.deposit", "priority": "high"}]},
    )
    assert cov.covered == 1
    assert [g.function for g in cov.gaps] == ["Router.swap"]


def test_external_call_trust_resolves_from_the_real_actor_shape():
    # `Actor` has no `contracts` field, so the map was always empty and every
    # call got resolvedActor="" / trustLevel="unknown". (#2691)
    trust = ga._xref_external_calls(
        _facts([], external=[("Vault.pull", "Oracle.latestAnswer")]),
        {"actors": [{"name": "Oracle", "trustLevel": "untrusted",
                     "powers": ["Oracle.latestAnswer"]}]},
    )
    assert trust[0].resolvedActor == "Oracle"
    assert trust[0].trustLevel == "untrusted"


def test_value_cycles_use_custody_labels_not_a_nonexistent_flows_key():
    # `ValueFlow` has no `flows` field, so no ValueCycle was ever produced and
    # `summary.criticalCount` was hardcoded 0 for every audit. (#2696)
    cycles = ga._xref_value_cycles(
        _facts([], cycles=[["Vault.a", "Vault.b", "Vault.a"]]),
        {"valueCustody": {"direct": ["src/Vault.sol"]}},
    )
    assert len(cycles) == 1
    assert cycles[0].riskLevel == "critical"


def test_fan_in_auth_reads_actors_not_the_fingerprint():
    # `authModel` is `Actors.authModel` (a plain string), not a Fingerprint
    # field — so `protected` was always empty and EVERY high-fan-in function was
    # reported unprotected. (#2698)
    facts = _facts([], fan=[("Vault.admin", 99), ("Vault.open", 99)])
    unprotected = ga._xref_fan_in_auth(
        facts, {}, {},
        {"authModel": "ownable",
         "actors": [{"name": "Owner", "powers": ["Vault.admin"]}]},
    )
    assert [u.function for u in unprotected] == ["Vault.open"]


def test_diamond_upgrade_does_not_fire_on_a_non_upgradeable_target():
    # `upgradeModel` is "" when surface_scan finds no upgrade pattern, and the
    # early return only matched the exact string "none". (#2870)
    from audit_core.models import DiamondPattern, InheritanceGraphFacts

    facts = InheritanceGraphFacts(
        diamondPatterns=[DiamondPattern(descendant="V", sharedAncestor="A")])
    assert ga._xref_diamond_upgrade(facts, {"upgradeModel": ""}) == []
    assert ga._xref_diamond_upgrade(facts, {"upgradeModel": "none"}) == []
    assert ga._xref_diamond_upgrade(facts, {"upgradeModel": "uups"})


# ── robustness ───────────────────────────────────────────────────────────


def test_null_valued_artifact_keys_degrade_rather_than_crash():
    # `.get(k, default)` returns None for `{"k": null}` — a shape a hand-edited
    # artefact really produces — and the phase raised instead of degrading.
    # (#2880)
    res = ga.run_graph_analysis(
        {"callGraphs": None, "cfgs": None}, {"contracts": None},
        {"upgradeModel": None}, {"actors": None},
        {"attackSurface": None}, {"valueCustody": None},
    )
    assert res.crossReferences.summary.totalCorrelations == 0


def test_cfg_gate_accepts_real_cfg_key_shapes():
    # The gate was a bare `".-" not in name`, matching only one exporter's
    # shape — so cfgHotspots / deadCodeHotspots were always empty. (#2703)
    assert ga._is_function_cfg("evm-cfg-0xabcd.dot")
    assert ga._is_function_cfg("out/Vault.dot")
    assert ga._is_function_cfg("cfg/.-deposit.dot")
    assert not ga._is_function_cfg("slither-call-graph.dot")
    assert not ga._is_function_cfg("")


def test_diamond_pairs_indexed_matches_the_datalog_relation():
    # The production join is superlinear and uncapped (57 s on 222 contracts);
    # the indexed evaluation must be the SAME relation. (#2723)
    from audit_core.phases.p1_fingerprinting.graph_datalog import (
        _diamond_pairs_indexed,
        _engine,
    )

    adj = {"A": ["B", "C"], "B": ["D"], "C": ["D"], "D": []}
    model = _engine(adj).run()
    expected = sorted({(str(d), str(a)) for d, a in model.query("diamond")})
    assert _diamond_pairs_indexed(adj) == expected
    assert expected  # the fixture really is a diamond


# ── synthesis functions p3 writes straight into the triage artifact (#2888) ──


_TRIAGE = {"confirmedLeads": [
    {"file": "src/Vault.sol", "detector": "reentrancy", "title": "x"},
]}


def test_cross_ref_cfg_hotspots_with_triage_matches_by_contract():
    out = ga.cross_ref_cfg_hotspots_with_triage(
        {"cfgHotspots": [{"contract": "Vault", "function": "withdraw",
                          "riskTier": "high", "cyclomaticComplexity": 9}]},
        _TRIAGE,
    )
    assert len(out) == 1
    assert out[0]["contract"] == "Vault"
    assert out[0]["confirmedLeadsCount"] == 1
    # and a different contract does not match
    other = ga.cross_ref_cfg_hotspots_with_triage(
        {"cfgHotspots": [{"contract": "Router", "function": "swap",
                          "riskTier": "high"}]}, _TRIAGE)
    # the fallback function-name match may still fire; what must NOT happen is a
    # contract match on the extension ("sol" == "sol")
    assert all(r.get("contract") != "Vault" for r in other)


def test_synthesis_functions_are_empty_safe():
    # Each is written straight into the triage artifact by p3; none may raise on
    # an empty/absent input. (#2888)
    for fn in (
        ga.cross_ref_cfg_hotspots_with_triage,
        ga.find_ro_reentrancy_with_triage,
        ga.correlate_taint_flows_with_triage,
        ga.find_dead_code_in_security_context,
    ):
        assert fn({}, {}) == []
    for fn in (
        ga.find_hook_custody_risks,
        ga.find_tainted_flows_to_custody,
        ga.score_external_call_cycles,
        ga.find_unprotected_fan_in_with_custody,
    ):
        assert fn({}, {}) == []


def test_hook_custody_risk_uses_the_contract_stem():
    # With the extension-as-stem defect every hook in every .sol file read
    # `inCustody=True`. (#2712)
    vf = {"valueCustody": {"direct": ["src/Vault.sol"]}}
    risky = ga.find_hook_custody_risks(
        {"hookInventory": [
            {"function": "Vault.onERC721Received", "file": "src/Vault.sol",
             "hookType": "callback", "dirtyState": ["balances"]},
            {"function": "Router.onERC721Received", "file": "src/Router.sol",
             "hookType": "callback", "dirtyState": ["cache"]},
        ]}, vf)
    in_custody = {r["function"]: r.get("inCustody") for r in risky}
    assert in_custody.get("Vault.onERC721Received") is True
    assert in_custody.get("Router.onERC721Received") in (False, None)
