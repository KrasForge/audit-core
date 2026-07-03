"""Tests for Mermaid classDiagram parser and trait analysis functions."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.models import (
    MermaidClassDiagram,
    TraitAnalysis,
    TraitHierarchyFacts,
)
from audit_core.phases.p1_fingerprinting.graph_analysis import (
    analyze_upgrade_topology,
    check_interface_completeness,
    compute_trait_surface,
    detect_privilege_escalation_paths,
    extract_auth_trait_graph,
    extract_cross_contract_trust,
    extract_trait_hierarchy,
    parse_mermaid_class_diagram,
    parse_mermaid_class_file,
    run_trait_analysis,
)


# ── Fixtures ───────────────────────────────────────────────────────────────

MINIMAL = """\
classDiagram
    class Auth {
        <<trait>>
    }
    class Ownable {
        <<trait>>
    }
    class Upgradeable {
        <<trait>>
    }
    class Pausable {
        <<trait>>
    }
    Ownable --|> Auth
    OFT ..|> Auth
    OFT ..|> Ownable
    OFT ..|> Upgradeable
    OFT ..|> Pausable
    Vault ..|> Auth
    Vault ..|> Ownable
"""

LZ_EXCERPT = """\
classDiagram
    class Auth {
        <<trait>>
    }
    class Ownable {
        <<trait>>
    }
    class RoleBasedAccessControl {
        <<trait>>
    }
    class MultiSig {
        <<trait>>
    }
    class Upgradeable {
        <<trait>>
    }
    class UpgradeableRbac {
        <<trait>>
    }
    class Worker {
        <<trait>>
    }
    class CustomAccountInterface {
        <<trait>>
    }
    class Pausable {
        <<trait>>
    }
    Ownable --|> Auth
    RoleBasedAccessControl --|> Auth
    UpgradeableRbac --|> Upgradeable
    UpgradeableRbac --|> RoleBasedAccessControl
    OFT ..|> Auth
    OFT ..|> Ownable
    OFT ..|> Upgradeable
    OFT ..|> Worker
    OFT ..|> Pausable
    OFT ..|> MultiSig
    OFT ..|> RoleBasedAccessControl
    OFT ..|> UpgradeableRbac
    OFT ..|> CustomAccountInterface
    LzDVN ..|> Auth
    LzDVN ..|> Ownable
    LzDVN ..|> Worker
    LzDVN ..|> Upgradeable
    LzExecutor ..|> Auth
    LzExecutor ..|> Ownable
    LzExecutor ..|> Worker
    EndpointV2 ..|> Auth
    EndpointV2 ..|> Ownable
    Upgrader ..|> Auth
    Upgrader ..|> Ownable
    Upgrader ..|> Upgradeable
"""


# ── parse_mermaid_class_diagram ────────────────────────────────────────────


class TestParseMermaidClassDiagram:
    def test_parses_traits_and_structs(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        assert "Auth" in cd.traits
        assert "Ownable" in cd.traits
        assert "OFT" in cd.structs
        assert "Vault" in cd.structs

    def test_impl_edges(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        assert ("OFT", "Auth") in cd.implEdges
        assert ("OFT", "Ownable") in cd.implEdges
        assert ("Vault", "Auth") in cd.implEdges

    def test_supertrait_edges(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        assert ("Ownable", "Auth") in cd.supertraitEdges

    def test_larger_diagram(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        assert len(cd.structs) == 5  # OFT, LzDVN, LzExecutor, EndpointV2, Upgrader
        assert len(cd.traits) >= 8
        assert ("UpgradeableRbac", "Upgradeable") in cd.supertraitEdges
        assert ("UpgradeableRbac", "RoleBasedAccessControl") in cd.supertraitEdges

    def test_empty_content(self):
        cd = parse_mermaid_class_diagram("")
        assert cd.traits == []
        assert cd.structs == []
        assert cd.implEdges == []

    def test_no_class_diagram_header(self):
        result = parse_mermaid_class_file(Path("/nonexistent.mmd"))
        assert result is None


class TestParseMermaidClassFile:
    def test_reads_file(self, tmp_path):
        p = tmp_path / "test.mmd"
        p.write_text(MINIMAL)
        cd = parse_mermaid_class_file(p)
        assert cd is not None
        assert "OFT" in cd.structs

    def test_non_class_diagram(self, tmp_path):
        p = tmp_path / "sequence.mmd"
        p.write_text("sequenceDiagram\n    A->>B: call\n")
        assert parse_mermaid_class_file(p) is None

    def test_missing_file(self):
        assert parse_mermaid_class_file(Path("/no/such/file.mmd")) is None


# ── extract_trait_hierarchy ────────────────────────────────────────────────


class TestExtractTraitHierarchy:
    def test_roots_and_leaves(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        h = extract_trait_hierarchy(cd)
        assert "Auth" in h.roots
        # Ownable is child of Auth, so not root
        assert "Ownable" not in h.roots

    def test_depth(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        h = extract_trait_hierarchy(cd)
        assert h.depth.get("Auth", -1) == 0
        assert h.depth.get("Ownable", -1) >= 1
        # UpgradeableRbac --|> Upgradeable and --|> RoleBasedAccessControl --|> Auth
        assert h.depth.get("UpgradeableRbac", -1) >= 2

    def test_supertraits_map(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        h = extract_trait_hierarchy(cd)
        assert "Upgradeable" in h.supertraits.get("UpgradeableRbac", [])
        assert "RoleBasedAccessControl" in h.supertraits.get("UpgradeableRbac", [])


# ── extract_auth_trait_graph ───────────────────────────────────────────────


class TestExtractAuthTraitGraph:
    def test_unprotected_structs(self):
        # Minimal diagram where a struct doesn't implement any auth trait
        mmd = """\
classDiagram
    class Auth {
        <<trait>>
    }
    OFT ..|> Auth
    Vault ..|> Auth
    Naked ..|> SomeTrait
"""
        cd = parse_mermaid_class_diagram(mmd)
        h = extract_trait_hierarchy(cd)
        ag = extract_auth_trait_graph(cd, h)
        assert "Naked" in ag.unprotectedStructs

    def test_inherited_auth(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        h = extract_trait_hierarchy(cd)
        ag = extract_auth_trait_graph(cd, h)
        # OFT implements Ownable which inherits Auth — both are auth
        oft_entries = [e for e in ag.entries if e.node == "OFT"]
        assert len(oft_entries) > 0
        all_auth_traits = set()
        for e in oft_entries:
            all_auth_traits.update(e.authTraits)
        assert "Auth" in all_auth_traits or "Ownable" in all_auth_traits


# ── compute_trait_surface ──────────────────────────────────────────────────


class TestComputeTraitSurface:
    def test_counts(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        surface = compute_trait_surface(cd)
        oft = next(e for e in surface if e.struct == "OFT")
        assert oft.traitCount == 4  # Auth, Ownable, Upgradeable, Pausable

    def test_risk_rating(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        surface = compute_trait_surface(cd)
        oft = next(e for e in surface if e.struct == "OFT")
        # OFT has 8 traits -> should be high or critical
        assert oft.risk in ("high", "critical")

    def test_sorted_descending(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        surface = compute_trait_surface(cd)
        counts = [e.traitCount for e in surface]
        assert counts == sorted(counts, reverse=True)


# ── detect_privilege_escalation_paths ──────────────────────────────────────


class TestDetectPrivilegeEscalation:
    def test_finds_escalation_via_supertrait(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        h = extract_trait_hierarchy(cd)
        paths = detect_privilege_escalation_paths(cd, h)
        # OFT implements UpgradeableRbac which has supertrait chain to Auth + Upgradeable
        # Check that at least one escalation path exists
        assert len(paths) >= 1

    def test_no_escalation_on_direct(self):
        # When a struct directly implements Auth, no escalation
        mmd = """\
classDiagram
    class Auth {
        <<trait>>
    }
    OFT ..|> Auth
"""
        cd = parse_mermaid_class_diagram(mmd)
        h = extract_trait_hierarchy(cd)
        paths = detect_privilege_escalation_paths(cd, h)
        assert len(paths) == 0


# ── check_interface_completeness ───────────────────────────────────────────


class TestCheckInterfaceCompleteness:
    def test_partial_implementation(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        entries = check_interface_completeness(cd, {"OFT", "Vault"})
        # Upgradeable only implemented by OFT, not Vault → missing
        upgradeable = next(
            (e for e in entries if e.trait == "Upgradeable"), None
        )
        assert upgradeable is not None
        assert "Vault" in upgradeable.missing

    def test_all_implementors_no_missing(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        entries = check_interface_completeness(cd, {"OFT", "Vault"})
        auth = next((e for e in entries if e.trait == "Auth"), None)
        assert auth is not None
        assert auth.missing == []


# ── extract_cross_contract_trust ───────────────────────────────────────────


class TestExtractCrossContractTrust:
    def test_shared_traits(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        trust = extract_cross_contract_trust(cd)
        # Auth is shared by OFT and Vault
        assert len(trust) >= 1
        all_external = []
        for e in trust:
            all_external.extend(e.externalTraits)
        assert "Auth" in all_external or "Ownable" in all_external

    def test_boundary_edges_created(self):
        cd = parse_mermaid_class_diagram(MINIMAL)
        trust = extract_cross_contract_trust(cd)
        total_edges = sum(len(e.boundaryEdges) for e in trust)
        assert total_edges >= 1


# ── analyze_upgrade_topology ───────────────────────────────────────────────


class TestAnalyzeUpgradeTopology:
    def test_finds_upgradeable_structs(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        h = extract_trait_hierarchy(cd)
        entries = analyze_upgrade_topology(cd, h)
        names = [e.struct for e in entries]
        assert "OFT" in names
        assert "Upgrader" in names

    def test_controlling_traits(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        h = extract_trait_hierarchy(cd)
        entries = analyze_upgrade_topology(cd, h)
        oft = next(e for e in entries if e.struct == "OFT")
        # OFT has auth controlling traits
        assert len(oft.controllingTraits) > 0

    def test_no_upgrade_when_absent(self):
        mmd = """\
classDiagram
    class Auth {
        <<trait>>
    }
    OFT ..|> Auth
"""
        cd = parse_mermaid_class_diagram(mmd)
        h = extract_trait_hierarchy(cd)
        entries = analyze_upgrade_topology(cd, h)
        assert len(entries) == 0


# ── run_trait_analysis (integration) ───────────────────────────────────────


class TestRunTraitAnalysis:
    def test_all_fields_populated(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        ta = run_trait_analysis(cd)
        assert isinstance(ta, TraitAnalysis)
        assert isinstance(ta.hierarchy, TraitHierarchyFacts)
        assert len(ta.traitSurface) > 0
        assert len(ta.upgradeTopology) > 0
        assert len(ta.authGraph.entries) > 0

    def test_with_scope_filter(self):
        cd = parse_mermaid_class_diagram(LZ_EXCERPT)
        ta = run_trait_analysis(cd, scope_contracts={"OFT", "LzDVN"})
        # Interface completeness should only consider scoped structs
        for entry in ta.interfaceCompleteness:
            for m in entry.missing:
                assert m in {"OFT", "LzDVN"}
