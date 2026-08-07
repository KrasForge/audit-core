"""p2: eight ways the threat model answered from the wrong place.

Found on Web3Bugs 042 (Code4rena Mochi, Oct 2021) — a CDP/stablecoin protocol
whose decisive surface is a Keydonix-style Uniswap-V2 TWAP oracle, laid out as a
three-project Hardhat monorepo.

Two of the eight are the expensive kind: a verdict computed from an input that
was not there. `privilege_minimization` reported a single un-timelocked EOA with
35 instant powers — unlimited USDM mint authority among them — as already at
least privilege, and `design_model_check` put `permanent-lock leads: 0` in its
report headline over zero decided queries. The rest are ordering and filtering.
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.surface_scan import largest_contract
from audit_core.phases.p2_threat_modeling.invariant_expressions import (
    apply_invariant_expressions,
    locus_from_related,
    prepare_invariant_expression_tasks,
)
from audit_core.phases.p2_threat_modeling.lifecycle_shapes import (
    find_lifecycle_shapes,
)
from audit_core.phases.p2_threat_modeling.privilege_minimization import (
    build_privilege_minimization,
)
from audit_core.phases.p2_threat_modeling.review_allocation import score_locus
from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
    power_risk_rank,
    rank_powers,
)

# ── #3567 — the honest "I cannot encode this yet" case ──────────────────


class TestUnencodableInvariant:

    def test_a_statement_with_no_expression_is_recorded(self):
        """The pass exists to raise the encoded-expression fraction, and it was
        raising it by DELETING the properties that would lower it. The one path
        that produces an honest, deliberately-unencoded invariant was
        unreachable, so `invariants.json` systematically over-reported its own
        coverage: everything in it carried an expression because everything
        without one was refused entry."""
        inv: dict = {"accounting": []}
        res = apply_invariant_expressions(inv, [{
            "invariantId": "inv-cssr-window-lower-bound",
            "statement": "the averaging interval has a caller-independent floor",
            "category": "accounting",
            "expression": "",
        }])
        assert res["skipped"] == []
        assert len(res["inserted"]) == 1
        assert inv["accounting"][0]["expression"] == ""
        assert inv["accounting"][0]["description"].startswith("the averaging")

    def test_a_payload_with_no_statement_is_still_refused(self):
        inv: dict = {"accounting": []}
        res = apply_invariant_expressions(
            inv, [{"invariantId": "inv-x", "expression": "a == b"}])
        assert len(res["skipped"]) == 1
        assert inv["accounting"] == []


# ── #3568 — the cap took the interesting half ───────────────────────────


class TestPowerOrdering:

    def test_oracle_configuration_outranks_a_generic_setter(self):
        """The cut was a source-order slice, so WHICH powers were dropped was
        decided by file-walk order. On a CDP protocol the oracle-configuration
        authority sets the price every borrow mints against, and it is exactly
        what the truncation took."""
        assert power_risk_rank("MochiCSSRv0.setPriceSource") > power_risk_rank(
            "MochiEngine.changeMochi")

    def test_upgrade_outranks_everything(self):
        assert power_risk_rank("upgradeTo") == 5

    def test_the_ordering_is_stable_within_a_band(self):
        ps = ["changeB", "changeA", "setPriceSource"]
        assert rank_powers(ps) == ["setPriceSource", "changeB", "changeA"]

    def test_the_whole_cssr_surface_survives_a_cap_of_25(self):
        cssr = ["MochiCSSRv0.delistAdapter", "MochiCSSRv0.setFiatPriceAdapter",
                "MochiCSSRv0.setPriceSource", "MochiCSSRv0.setLiquiditySource",
                "ChainlinkAdapter.setFeed",
                "UniswapV2TokenAdapter.setMinimumLiquidity"]
        filler = [f"MochiEngine.change{i}" for i in range(30)]
        kept = rank_powers([*filler, *cssr])[:25]
        assert set(cssr) <= set(kept)


# ── #3569 — a verdict over an input that was not there ──────────────────


def _actor(name, powers, enforced):
    return {"actors": [{
        "name": name, "trustLevel": "trusted", "instant": True,
        "powers": powers, "enforcedBy": enforced, "type": "modifier-discovered",
    }]}


class TestPrivilegeMinimization:

    GOV = _actor(
        "gov", ["changeMinter (src/E.sol)", "changeCSSR (src/E.sol)"],
        {"changeMinter (src/E.sol)": "onlyGov",
         "changeCSSR (src/E.sol)": "onlyGov"})

    def test_no_matrix_is_undecided(self):
        """`needed` is a fixed point by construction — the action model is
        synthesised one-to-one from the role's own code-enforced powers — so
        `isLeastPrivilege` was forced true for exactly the normal case: a role
        whose powers are all modifier-guarded."""
        r = build_privilege_minimization(self.GOV, {})
        assert not r.roles[0].isLeastPrivilege
        assert "privilegeMatrix" in r.coverageLimitation

    def test_the_affirmative_sentence_is_withheld(self):
        """"Every code-enforced role is already at least privilege, which is a
        result and not an absence" is correct practice applied to an UN-COMPUTED
        field, which converts a missing input into a safety claim about the most
        over-privileged thing in the target."""
        r = build_privilege_minimization(self.GOV, {})
        assert "already at least privilege" not in r.notes

    def test_a_matrix_restores_the_verdict(self):
        tm = {"privilegeMatrix": [
            {"role": "gov", "function": "changeMinter (src/E.sol)",
             "canSteal": True, "canFreeze": False, "canBrick": False},
            {"role": "gov", "function": "changeCSSR (src/E.sol)",
             "canSteal": True, "canFreeze": False, "canBrick": False},
        ]}
        r = build_privilege_minimization(self.GOV, tm)
        assert r.coverageLimitation == ""
        assert r.roles[0].isLeastPrivilege


class TestDangerousPowerKeywords:

    def test_swapping_the_price_feed_can_steal(self):
        """`changeCSSR` swaps Mochi's ENTIRE price feed in one call and came back
        canSteal/canFreeze/canBrick all false; `setPriceSource` matched only
        because `setprice` happens to be a prefix of it."""
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            _DANGEROUS_POWER_KEYWORDS,
        )
        for kw in ("cssr", "pricesource", "setfeed", "priceadapter"):
            assert _DANGEROUS_POWER_KEYWORDS[kw][0] is True, kw


# ── #3570 — a knapsack over a constant weight ───────────────────────────


class TestReviewAllocationWeights:

    def test_an_unevidenced_symbol_gets_no_access_control_credit(self):
        """With terms 5-7 unpopulated, "no access control recorded" was the only
        discriminating term left — so it promoted exactly the entries that
        cannot carry a bug. `Settled` (an event) and `baseFee` (`public pure`,
        returns 5/1000) each scored 6 and each took an hour."""
        risk, _hours, drivers = score_locus(
            {"entryPoint": "Settled", "priority": 1, "accessControl": ""})
        assert "no access control recorded" not in drivers
        assert risk == 5

    def test_a_symbol_with_real_evidence_still_gets_it(self):
        risk, _hours, drivers = score_locus({
            "entryPoint": "borrow", "priority": 1, "accessControl": "",
            "stateVarsReadWritten": ["debt"], "externalCalls": ["oracle.get"],
        })
        assert "no access control recorded" in drivers
        assert risk > 5

    def test_an_event_never_enters_the_queue(self):
        from audit_core.phases.p2_threat_modeling.review_planning import (
            _extract_entry_points,
        )
        fp = {"abiFingerprints": [{"recoveredABI": [
            {"name": "Settled", "type": "event"},
            {"name": "borrow", "type": "function", "mutability": "nonpayable"},
            {"name": "baseFee", "type": "function", "mutability": "pure"},
        ]}]}
        names = {e["entryPoint"] for e in _extract_entry_points({}, fp)}
        assert names == {"borrow"}


# ── #3571 — an `internal pure` library function is not a lifecycle ──────


class TestLifecycleShapes:

    def test_a_divide_by_zero_guard_is_not_an_entry_gate(self):
        """`require(f.denominator != 0)` inside `Float.multiply` is a
        divide-by-zero check on a MEMORY struct field. Ten of Mochi's 26
        high-severity risks were `Float.*` and five more `Rlp`'s `len`, a
        local — all `internal pure` with no storage access at all."""
        src = ("library Float {\n"
               "  struct float { uint256 numerator; uint256 denominator; }\n"
               "  function multiply(uint256 a, float memory f) internal pure "
               "returns(uint256) { require(f.denominator != 0); return a; }\n"
               "  function divide(uint256 a, float memory f) internal pure "
               "returns(uint256) { require(f.denominator != 0); return a; } }")
        assert find_lifecycle_shapes(src, "Float.sol") == []

    def test_a_real_sentinel_lifecycle_survives(self):
        src = ("contract E { uint256 public preparedBlockNumber;\n"
               "  function fulfill() external { require(preparedBlockNumber > 0);"
               " preparedBlockNumber = 0; }\n"
               "  function cancel() external { require(preparedBlockNumber > 0);"
               " preparedBlockNumber = 0; } }")
        shapes = find_lifecycle_shapes(src, "E.sol")
        assert [s.stateVariable for s in shapes] == ["preparedBlockNumber"]

    def test_the_header_guard_is_recorded(self):
        """Every promoted transition carried an EMPTY `modifierGuard`, so the A4
        "no access control detected" claim was made from a field that is always
        empty — and four `external onlyGov` functions were reported as unguarded
        at severity high. An empty field is unknown, not absent."""
        src = ("contract C { address public a;\n"
               "  function listAdapter(address x) external onlyGov "
               "{ require(a != 0); a = x; }\n"
               "  function delistAdapter(address x) external onlyGov "
               "{ require(a != 0); a = address(0); } }")
        shapes = find_lifecycle_shapes(src, "C.sol")
        assert shapes
        guards = dict(shapes[0].functionGuards)
        assert guards["listAdapter"] == "onlyGov"
        assert guards["delistAdapter"] == "onlyGov"


# ── #3572 — a headline zero over zero decided queries ───────────────────


class TestLockLeadHeadline:

    def test_nothing_decided_reads_as_undecided(self):
        """`AG(EF exit)` needs no model checker, so on a box without one it is
        the only half that produces anything — and it is what an auditor reads.
        A headline `0` would have argued against four real permanent locks."""
        from audit_core.render import _lock_lead_headline
        out = _lock_lead_headline({
            "permanentLockLeads": None, "permanentLockDecided": 0,
            "permanentLockQueries": 8})
        assert "UNDECIDED" in out
        assert "0 of 8" in out

    def test_a_full_sweep_reads_as_a_count(self):
        from audit_core.render import _lock_lead_headline
        assert _lock_lead_headline({
            "permanentLockLeads": 0, "permanentLockDecided": 8,
            "permanentLockQueries": 8}) == "0"

    def test_a_partial_sweep_names_the_denominator(self):
        from audit_core.render import _lock_lead_headline
        out = _lock_lead_headline({
            "permanentLockLeads": 2, "permanentLockDecided": 3,
            "permanentLockQueries": 8})
        assert out == "2 from 3 of 8 decided"


# ── #3573 — zero files scanned is not a clean scan ──────────────────────


class TestCrossChainDiscovery:

    def test_a_monorepo_is_not_invisible(self, tmp_path):
        """Discovery was four hardcoded ROOT-level directory names. On a
        three-project Hardhat monorepo none of them exists at the root, so
        `totalFilesScanned` was 0 and every pass iterated an empty list."""
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _sol_files,
        )
        d = tmp_path / "projects" / "mochi-core" / "contracts"
        d.mkdir(parents=True)
        (d / "Vault.sol").write_text("contract Vault {}")
        assert [p.name for p in _sol_files(tmp_path)] == ["Vault.sol"]

    def test_vendored_code_is_still_excluded(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _sol_files,
        )
        d = tmp_path / "node_modules" / "@lz" / "contracts"
        d.mkdir(parents=True)
        (d / "Endpoint.sol").write_text("contract Endpoint {}")
        assert _sol_files(tmp_path) == []

    def test_an_empty_scan_says_so(self, tmp_path):
        """The verdict and the failure were the same bytes."""
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            scan_cross_chain_code,
        )
        report = scan_cross_chain_code(tmp_path)
        assert report.totalFilesScanned == 0
        assert "UNKNOWN, not" in report.skippedReason


# ── #3574 — a field with five readers and no writer ─────────────────────


class TestInvariantExpressionTasks:

    def test_the_locus_comes_from_related(self):
        """`InvariantEntry` has no `locus` attribute, so this was structurally
        always "" for anything `spec_reconstruction` wrote, on every target.
        The information was already in `related`."""
        assert locus_from_related(
            ["MochiVault.borrow", "USDM.mint"]) == "MochiVault"
        assert locus_from_related(["borrow"]) == ""

    def test_related_reaches_the_task_context(self):
        tasks = prepare_invariant_expression_tasks({"accounting": [{
            "id": "acc-4", "description": "totalAssets >= totalDebt",
            "category": "accounting",
            "related": ["MochiVault.borrow", "MochiVault.repay"],
        }]})
        t = tasks["tasks"][0]
        assert t["locus"] == "MochiVault"
        assert t["context"]["related"] == ["MochiVault.borrow", "MochiVault.repay"]

    def test_an_empty_member_list_is_declared_in_the_instructions(self):
        """The instruction text points at `context.publicMembers` as the guard
        against the exact failure it warns about ("a wrong guess costs a real
        property") and supplied an empty list on every task of every target."""
        tasks = prepare_invariant_expression_tasks(
            {"accounting": [{"id": "a", "description": "d"}]})
        assert "EMPTY" in tasks["tasks"][0]["instructions"]

    def test_a_supplied_member_list_carries_no_warning(self):
        tasks = prepare_invariant_expression_tasks(
            {"accounting": [{"id": "a", "description": "d"}]},
            public_members=["totalAssets", "totalDebt"])
        assert "EMPTY" not in tasks["tasks"][0]["instructions"]
        assert tasks["tasks"][0]["context"]["publicMembers"] == [
            "totalAssets", "totalDebt"]


class TestPrimaryContract:

    def test_the_largest_contract_wins(self):
        """Five readers and NO writer: `public_members(repo, "")` returned `[]`
        on every task of every target, and `design_model_check` silently
        scaffolded against the literal string "Target"."""
        code = ("interface IVault { function borrow() external; }\n"
                "contract Small { uint256 a; }\n"
                "contract MochiVault { uint256 a; uint256 b; uint256 c;"
                " function borrow() external {} }")
        assert largest_contract(code)[1] == "MochiVault"

    def test_an_interface_only_file_names_nothing(self):
        assert largest_contract("interface IV { function f() external; }") == (0, "")
