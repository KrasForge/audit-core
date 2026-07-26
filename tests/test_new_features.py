"""Tests for new features: storage layout diff, ERC compliance matrix,
known-exploit pattern matcher, Foundry invariant harness generation,
and graph centrality scoring."""

from __future__ import annotations

from pathlib import Path

# ── Feature 3: Storage Layout Diff ──────────────────────────────────────


class TestStorageLayoutDiff:
    """Tests for diff_storage_layouts in storage_layout_viz."""

    def test_identical_layouts_report_safe(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        layout = {
            "storage": [
                {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
                {"slot": "1", "label": "balance", "type": "t_uint256", "offset": 0},
            ]
        }
        report = diff_storage_layouts(layout, layout, "abc", "def")
        assert report.safe is True
        assert len(report.diffs) == 0
        assert report.baseCommit == "abc"
        assert report.headCommit == "def"

    def test_added_slot_detected(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "balance", "type": "t_uint256", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert len(report.diffs) == 1
        assert report.diffs[0].change == "added"
        assert report.diffs[0].newLabel == "balance"

    def test_removed_slot_detected(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "balance", "type": "t_uint256", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert len(report.diffs) == 1
        assert report.diffs[0].change == "removed"
        assert report.diffs[0].risk == "high"

    def test_type_changed_is_critical(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "value", "type": "t_uint256", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "value", "type": "t_address", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert report.safe is False
        assert len(report.diffs) == 1
        assert report.diffs[0].change == "type-changed"
        assert report.diffs[0].risk == "critical"

    def test_renamed_slot_low_risk(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "oldName", "type": "t_uint256", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "newName", "type": "t_uint256", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert report.diffs[0].change == "renamed"
        assert report.diffs[0].risk == "low"

    def test_gap_removed_flagged(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "5", "label": "__gap", "type": "t_uint256[50]", "offset": 0},
        ]}
        head = {"storage": []}
        report = diff_storage_layouts(base, head)
        assert len(report.gapExhausted) == 1
        assert "__gap" in report.gapExhausted[0] or "gap" in report.gapExhausted[0]

    def test_empty_layouts(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        report = diff_storage_layouts({}, {})
        assert report.safe is True
        assert len(report.diffs) == 0

    def test_to_dict_roundtrip(self):
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "x", "type": "t_uint256", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "y", "type": "t_uint256", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        d = report.to_dict()
        assert isinstance(d, dict)
        assert "diffs" in d
        assert isinstance(d["diffs"], list)

    def test_pure_rename_not_a_collision(self):
        # #951: a same-slot/offset/type rename is layout-preserving — it must
        # not be reported as a newSlotCollision, and the diff stays low-risk.
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "_owner", "type": "t_address", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert [d.change for d in report.diffs] == ["renamed"]
        assert report.diffs[0].risk == "low"
        assert report.newSlotCollisions == []
        assert report.safe is True

    def test_collision_key_includes_contract(self):
        # #951: slot0 of two *different* contracts must not collide.
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "a", "type": "t_address", "offset": 0,
             "contract": "A.sol:A"},
            {"slot": "0", "label": "b", "type": "t_uint256", "offset": 0,
             "contract": "B.sol:B"},
        ]}
        report = diff_storage_layouts(base, base)
        assert report.newSlotCollisions == []
        assert report.safe is True

    def test_type_change_is_a_collision(self):
        # #951: a genuine type/meaning change at a reused slot IS a collision.
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "v", "type": "t_uint256", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "v", "type": "t_address", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert len(report.newSlotCollisions) == 1
        assert report.safe is False

    def test_insertion_shifts_following_variables(self):
        # #952: inserting a variable pushes every following variable to a new
        # slot — the core upgrade hazard. Displaced vars must be "shifted",
        # not surfaced as unrelated removed+added pairs.
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "balance", "type": "t_uint256", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "inserted", "type": "t_uint256", "offset": 0},
            {"slot": "2", "label": "balance", "type": "t_uint256", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        by_change = {d.change: d for d in report.diffs}
        assert "shifted" in by_change
        shifted = by_change["shifted"]
        assert shifted.newLabel == "balance" and shifted.oldLabel == "balance"
        assert shifted.oldSlot == "1" and shifted.newSlot == "2"
        assert shifted.risk == "high"
        assert by_change["added"].newLabel == "inserted"
        # A slot move corrupts proxied storage → not safe.
        assert report.safe is False
        # 'balance' must never appear as removed or added.
        assert not any(
            d.oldLabel == "balance" and d.change == "removed"
            for d in report.diffs
        )
        assert not any(
            d.newLabel == "balance" and d.change == "added"
            for d in report.diffs
        )

    def test_append_at_end_is_safe(self):
        # Appending a fresh variable after the last slot preserves layout.
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )

        base = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "added", "type": "t_uint256", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert [d.change for d in report.diffs] == ["added"]
        assert report.safe is True


# ── Feature 5: ERC Compliance Matrix ───────────────────────────────────


class TestErcCompliance:
    """Tests for ERC compliance scanning."""

    def test_detect_erc4626_standard(self):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            detect_standards,
        )

        source = """
        function convertToShares(uint256 assets) public view returns (uint256) {}
        function convertToAssets(uint256 shares) public view returns (uint256) {}
        contract MyVault is ERC4626 {}
        """
        standards = detect_standards(source)
        assert "ERC-4626" in standards

    def test_detect_erc20_standard(self):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            detect_standards,
        )

        source = """
        function totalSupply() public view returns (uint256) {}
        function balanceOf(address owner) public view returns (uint256) {}
        function transfer(address to, uint256 amount) external returns (bool) {}
        function approve(address spender, uint256 amount) external returns (bool) {}
        function allowance(address owner, address spender) external view returns (uint256) {}
        """
        standards = detect_standards(source)
        assert "ERC-20" in standards

    def test_no_standards_in_empty_source(self):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            detect_standards,
        )

        assert detect_standards("") == []

    def test_erc4626_rounding_check_pass(self):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc4626_rounding,
        )

        source = """
        function convertToShares(uint256 assets) public view returns (uint256) {
            return Math.mulDiv(assets, totalSupply(), totalAssets());
        }
        function convertToAssets(uint256 shares) public view returns (uint256) {
            return Math.mulDiv(shares, totalAssets(), totalSupply());
        }
        """
        checks = _check_erc4626_rounding(source, "TestVault")
        statuses = {c.checkId: c.status for c in checks}
        assert statuses.get("ERC4626-ROUND-01") == "pass"
        assert statuses.get("ERC4626-ROUND-02") == "pass"

    def test_erc4626_rounding_check_detects_muldivup(self):
        # #915: round-up via mulDivUp (solmate/solady) must fail, not just ceilDiv.
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc4626_rounding,
        )

        source = """
        function convertToShares(uint256 assets) public view returns (uint256) {
            return assets.mulDivUp(totalSupply(), totalAssets());
        }
        """
        checks = _check_erc4626_rounding(source, "TestVault")
        statuses = {c.checkId: c.status for c in checks}
        assert statuses.get("ERC4626-ROUND-01") == "fail"

    def test_erc4626_rounding_check_detects_manual_ceil(self):
        # #915: the manual `(a*b + denom - 1) / denom` ceil idiom must fail.
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc4626_rounding,
        )

        source = """
        function convertToAssets(uint256 shares) public view returns (uint256) {
            return (shares * totalAssets() + totalSupply() - 1) / totalSupply();
        }
        """
        checks = _check_erc4626_rounding(source, "TestVault")
        statuses = {c.checkId: c.status for c in checks}
        assert statuses.get("ERC4626-ROUND-02") == "fail"

    def test_erc4337_magic_requires_validation_data(self):
        # #900: validateUserOp with no validationData/SIG_VALIDATION must NOT pass
        # just because a bare `0x` appears somewhere (it does in every file).
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc4337_validation,
        )

        source = """
        function validateUserOp(UserOperation calldata op, bytes32 h, uint256 f)
            external returns (uint256)
        {
            bytes32 mask = 0xffff;
            return 42;
        }
        """
        checks = _check_erc4337_validation(source, "Wallet")
        magic = next(c for c in checks if c.checkId == "ERC4337-VALIDATE-02")
        assert magic.status == "warning"

    def test_erc4337_magic_passes_with_validation_data(self):
        # #900: a proper validationData return still passes.
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc4337_validation,
        )

        source = """
        function validateUserOp(UserOperation calldata op, bytes32 h, uint256 f)
            external returns (uint256 validationData)
        {
            validationData = 0;
        }
        """
        checks = _check_erc4337_validation(source, "Wallet")
        magic = next(c for c in checks if c.checkId == "ERC4337-VALIDATE-02")
        assert magic.status == "pass"

    def test_erc2612_nonce_check_fail(self):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc2612_replay,
        )

        # Missing nonce increment
        source = """
        function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
            // no nonce handling
        }
        """
        checks = _check_erc2612_replay(source, "TestToken")
        nonce_check = next(c for c in checks if c.checkId == "ERC2612-NONCE-01")
        assert nonce_check.status == "fail"

    def test_run_erc_compliance_no_sol_files(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            run_erc_compliance,
        )

        result = run_erc_compliance(tmp_path, {}, {}, output_dir=tmp_path)
        assert result.passCount == 0
        assert result.failCount == 0
        assert "no Solidity" in result.notes

    def test_run_erc_compliance_with_vault(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            run_erc_compliance,
        )

        src_dir = tmp_path / "src"
        src_dir.mkdir()
        vault_sol = src_dir / "Vault.sol"
        vault_sol.write_text("""
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;
        import "ERC4626.sol";
        contract Vault is ERC4626 {
            function convertToShares(uint256 assets) public view returns (uint256) {
                return Math.mulDiv(assets, totalSupply(), totalAssets());
            }
            function convertToAssets(uint256 shares) public view returns (uint256) {
                return Math.mulDiv(shares, totalAssets(), totalSupply());
            }
        }
        """)

        result = run_erc_compliance(tmp_path, {}, {}, output_dir=tmp_path)
        assert "ERC-4626" in result.detectedStandards
        assert len(result.checks) > 0

    def test_to_dict(self):
        from audit_core.models import ErcComplianceMatrix

        m = ErcComplianceMatrix(detectedStandards=["ERC-20"])
        d = m.to_dict()
        assert d["detectedStandards"] == ["ERC-20"]


# ── Feature 6: Known-Exploit Pattern Matcher ──────────────────────────


class TestKnownExploitMatcher:
    """Tests for the known-exploit pattern matching engine."""

    def test_no_matches_on_empty_artifacts(self):
        from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
            match_known_exploits,
        )

        report = match_known_exploits({}, {})
        assert len(report.matches) == 0
        assert report.patternsChecked == 0

    def test_euler_pattern_match(self):
        from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
            match_known_exploits,
        )

        attack_surface = {
            "functions": [
                {"name": "donateToReserves", "risk": "high"},
                {"name": "eToken mint", "detail": "dToken debt tracking"},
            ],
        }
        triage = {
            "confirmed": [
                {"reason": "self-liquidation path with collateral factor manipulation"},
            ],
        }
        report = match_known_exploits(attack_surface, triage)
        euler_matches = [m for m in report.matches if "Euler" in m.exploitName]
        assert len(euler_matches) > 0
        assert euler_matches[0].bugClass == "donation-attack"

    def test_read_only_reentrancy_match(self):
        from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
            match_known_exploits,
        )

        attack_surface = {
            "externalCalls": [{"detail": "read-only reentrancy via getRate callback"}],
        }
        triage = {
            "suspicious": [{"reason": "view reentrancy stale price mid-update"}],
        }
        report = match_known_exploits(attack_surface, triage)
        ro_matches = [m for m in report.matches if "Read-Only" in m.exploitName]
        assert len(ro_matches) > 0

    def test_confidence_levels(self):
        from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
            match_known_exploits,
        )

        # Trigger all 3 Euler patterns for high confidence
        attack_surface = {
            "fn": "donateToReserves eToken dToken collateral factor self-liquidation"
        }
        triage = {}
        report = match_known_exploits(attack_surface, triage)
        euler_matches = [m for m in report.matches if "Euler" in m.exploitName]
        # `if euler_matches:` made this — the only coverage of the "high" tier —
        # vacuous: emptying the Euler pattern list or renaming its keywords
        # produces no matches at all and the test still passed. (#3242)
        assert euler_matches, "Euler donation-attack pattern produced no match"
        assert euler_matches[0].confidence == "high"
        assert report.highConfidenceCount >= 1

    def test_single_pattern_hit_is_low_confidence(self):
        # #1052: one pattern hit must score "low", not "medium" — and must not
        # inflate highConfidenceCount.
        from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
            match_known_exploits,
        )

        report = match_known_exploits({"fn": "donateToReserves"}, {})
        euler = [m for m in report.matches if "Euler" in m.exploitName]
        assert euler and euler[0].confidence == "low"
        assert report.highConfidenceCount == 0

    def test_orchestrator_saves_raw(self, tmp_path):
        from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
            run_known_exploit_matching,
        )

        report = run_known_exploit_matching(
            triage={}, attack_surface={}, output_dir=tmp_path,
        )
        assert isinstance(report.to_dict(), dict)

    def test_report_to_dict_structure(self):
        from audit_core.models import KnownExploitReport

        r = KnownExploitReport(patternsChecked=5, highConfidenceCount=0)
        d = r.to_dict()
        assert "matches" in d
        assert "patternsChecked" in d


# ── Feature 4: Foundry Invariant Harness Generation ───────────────────


class TestInvariantHarnessGeneration:
    """Tests for the Foundry invariant harness generator."""

    def test_generate_single_harness(self):
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            generate_invariant_harness,
        )

        invariants = [
            {"id": "INV-001", "description": "Balance must never decrease", "category": "accounting", "confidence": "high"},
            {"id": "INV-002", "description": "Only admin can pause", "category": "authorization", "confidence": "medium"},
        ]
        code = generate_invariant_harness("Vault", invariants, ["deposit", "withdraw"])
        assert "InvariantTest_Vault" in code
        assert "invariant_INV_001" in code
        assert "invariant_INV_002" in code
        assert "forge-std/StdInvariant.sol" in code
        assert "Balance must never decrease" in code

    def test_generate_harness_no_invariants(self):
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            generate_invariant_harness,
        )

        code = generate_invariant_harness("Token", [], [])
        assert "InvariantTest_Token" in code
        assert "no invariants specified" in code

    def test_run_invariant_harness_generation_writes_files(self, tmp_path):
        from audit_core.models import HandlerScaffold
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            run_invariant_harness_generation,
        )

        scaffolds = [
            HandlerScaffold(contract="Vault", functions=["deposit", "withdraw"]),
        ]
        invariants = {
            "accounting": [
                {"id": "INV-001", "description": "Sum invariant", "contract": "Vault"},
            ],
        }
        paths = run_invariant_harness_generation(
            tmp_path, {}, invariants, scaffolds, output_dir=tmp_path,
        )
        assert len(paths) == 1
        assert Path(paths[0]).exists()
        content = Path(paths[0]).read_text()
        assert "InvariantTest_Vault" in content

    def test_soroban_skips_harness_gen(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            run_invariant_harness_generation,
        )

        paths = run_invariant_harness_generation(
            tmp_path, {"framework": "soroban"}, {}, [], output_dir=tmp_path,
        )
        assert paths == []

    def test_orchestrator_populates_invariant_harnesses(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            run_semi_automated_testing,
        )

        workspace = run_semi_automated_testing(
            tmp_path,
            fingerprint={"topRiskContracts": []},
            test_prep={},
            invariants_json={},
            threat_model={},
            output_dir=tmp_path,
        )
        # invariantHarnesses field exists (may be empty with no contracts)
        assert isinstance(workspace.invariantHarnesses, list)


# ── Feature 7: Centrality Scoring ─────────────────────────────────────


class TestCentralityScoring:
    """Tests for compute_centrality_scores in graph_analysis."""

    def test_empty_graph(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            compute_centrality_scores,
        )

        scores = compute_centrality_scores({})
        assert scores == []

    def test_simple_chain(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            compute_centrality_scores,
        )

        # A -> B -> C
        adj = {"A": ["B"], "B": ["C"], "C": []}
        scores = compute_centrality_scores(adj)
        assert len(scores) == 3
        # B should be the bridge (highest betweenness)
        by_node = {s.node: s for s in scores}
        assert by_node["B"].rank <= 2  # B should rank high

    def test_hub_classification(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            compute_centrality_scores,
        )

        # Hub: high fan-in AND high fan-out
        adj = {
            "Hub": ["A", "B", "C", "D", "E"],
            "A": ["Hub"], "B": ["Hub"], "C": ["Hub"],
            "D": ["Hub"], "E": ["Hub"],
        }
        scores = compute_centrality_scores(adj)
        by_node = {s.node: s for s in scores}
        assert by_node["Hub"].classification == "hub"

    def test_authority_classification(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            compute_centrality_scores,
        )

        # Authority: high fan-in, low fan-out
        adj = {
            "Target": [],
            "A": ["Target"], "B": ["Target"], "C": ["Target"],
            "D": ["Target"], "E": ["Target"],
        }
        scores = compute_centrality_scores(adj)
        by_node = {s.node: s for s in scores}
        assert by_node["Target"].classification == "authority"
        assert by_node["Target"].inDegree == 5

    def test_ranks_assigned(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            compute_centrality_scores,
        )

        adj = {"A": ["B"], "B": ["C"], "C": []}
        scores = compute_centrality_scores(adj)
        ranks = sorted(s.rank for s in scores)
        assert ranks == [1, 2, 3]

    def test_centrality_wired_into_call_graph_facts(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            extract_call_graph_facts,
        )

        edges = [("A.foo", "B.bar"), ("B.bar", "C.baz")]
        facts = extract_call_graph_facts(edges, {"A", "B", "C"})
        assert len(facts.centralityScores) > 0
        nodes = {s.node for s in facts.centralityScores}
        assert "B.bar" in nodes

    def test_single_node_graph(self):
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            compute_centrality_scores,
        )

        adj = {"A": []}
        scores = compute_centrality_scores(adj)
        assert len(scores) == 1
        assert scores[0].node == "A"
        assert scores[0].classification == "peripheral"
