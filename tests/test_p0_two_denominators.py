"""p0: seven ways Phase 0 answered from the wrong place, or not at all.

Found on Web3Bugs 042 (Code4rena Mochi, Oct 2021), a 3-project Hardhat monorepo
with `node_modules` absent and a beacon-proxy upgrade model:

- **#3549** — every `sbom` probe was anchored at the repo root, so a workspace
  that puts its projects one level down returned an empty SBOM with no
  `skippedReason` — while `scope_recon` on the same repo found 31 dependencies
  from those same files. Two Phase-0 artefacts contradicting each other.
- **#3550** — the README's `### Known Issues` section was dropped, so a
  Code4rena target reported 0 sponsor-declared issues. A finding that duplicates
  one is INVALID, so this routes review into pre-invalidated territory.
- **#3551** — `intake` copies the out-of-scope list into its questionnaire, and
  the scope guard flagged all 20 entries as violating the glob they came from.
- **#3552** — `deployment_set` listed a pure interface as a factory and omitted
  the CREATE2 deployer that mints every proxy.
- **#3553** — `buildReproducible: false` on a target whose deps were never
  installed reads as "the pinned source does not build". It is not.
- **#3554** — `severityRubric` had no producer, so every run surfaced it empty.
- **#3555** — the checklist said 15 p0 tools and the ledger expected 13, so the
  completeness contract had two denominators.
"""

from __future__ import annotations

import json

from audit_core.phase_surface import TOOLS
from audit_core.phases.p0_scoping.deployment_enumeration import (
    is_deployable_source,
    static_proxy_pairs,
)
from audit_core.phases.p0_scoping.provenance_check import (
    build_status,
    dependencies_installed,
)
from audit_core.phases.p0_scoping.scope_recon import (
    known_issues_from_sections,
    project_roots,
)
from audit_core.scope_guard import out_of_scope_references

# ── #3549 — a workspace has more than one project ──────────────────────


def _monorepo(tmp_path):
    for name, solc in (("mochi-core", "0.8.7"), ("mochi-cssr", "0.8.7"),
                       ("mochi-library", "0.8.6")):
        d = tmp_path / "projects" / name
        d.mkdir(parents=True)
        (d / "package.json").write_text(json.dumps({
            "dependencies": {f"@dep/{name}": "1.2.3"},
        }))
        (d / "hardhat.config.ts").write_text(
            f'export default {{ solidity: "{solc}" }};\n')
    return tmp_path


def test_every_project_in_a_workspace_is_found(tmp_path):
    roots = project_roots(_monorepo(tmp_path))
    assert sorted(r.name for r in roots) == [
        "mochi-core", "mochi-cssr", "mochi-library"]


def test_a_single_project_layout_is_unchanged(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "hardhat.config.ts").write_text("export default {};")
    assert project_roots(tmp_path) == [tmp_path]


def test_the_sbom_reads_every_project(tmp_path):
    from audit_core.phases.p0_scoping.sbom_ingestion import run_sbom

    sbom = run_sbom(_monorepo(tmp_path))
    names = {d.name for d in sbom.directDependencies}
    assert names == {
        "@dep/mochi-core", "@dep/mochi-cssr", "@dep/mochi-library"}, (
        "an empty SBOM read as 'no dependencies' rather than 'I did not look'"
    )
    assert len(sbom.projectsScanned) == 4  # the root plus three projects


# ── #3550 — the sponsor's own declaration ──────────────────────────────


_README = """
# Mochi

## Contest scope

Some prose about the protocol.

### :closed_book: Known Issues

- Rebase tokens cannot be supported with the mochi vault
- Anyone can deploy vault by faking the uniswap liquidity and steal funds

### :fire: Potential Concerns

- The liquidation curve may be too aggressive under volatility

## Setup

- npm install
"""


class TestReadmeKnownIssues:

    def test_the_section_entries_are_captured(self):
        found = known_issues_from_sections(_README, "README.md")
        titles = [e.title for e in found]
        assert "Rebase tokens cannot be supported with the mochi vault" in titles
        assert any("faking the uniswap liquidity" in t for t in titles)

    def test_the_adjacent_concerns_section_is_captured_too(self):
        titles = [e.title for e in known_issues_from_sections(_README, "R.md")]
        assert any("liquidation curve" in t for t in titles)

    def test_the_next_section_does_not_leak_in(self):
        titles = [e.title for e in known_issues_from_sections(_README, "R.md")]
        assert not any("npm install" in t for t in titles), (
            "the section ends at the next heading of the same or higher level"
        )

    def test_no_severity_is_invented(self):
        """The sponsor graded nothing; `_severity_from_id` would make one up."""
        assert all(e.severity == "" for e in
                   known_issues_from_sections(_README, "R.md"))

    def test_ordinary_prose_is_not_a_declaration(self):
        """#3008's lesson: the gate is the HEADING, not the words."""
        text = "## Notes\n\n- This is a known issue we accept in production\n"
        assert known_issues_from_sections(text, "R.md") == []


# ── #3551 — the exclusion list is the declaration, not a breach ─────────


class TestScopeGuardTautology:

    def test_the_out_of_scope_list_does_not_violate_itself(self):
        artifact = {"questionnaire": {"outOfScope": [
            "node_modules/@chainlink/contracts/src/v0.4/Oracle.sol",
            "node_modules/@openzeppelin/contracts/token/ERC20/ERC20.sol",
        ]}}
        assert out_of_scope_references(
            artifact, {"outOfScope": ["node_modules/"]}) == [], (
            "the location of a real violation can never be the out-of-scope "
            "list"
        )

    def test_a_real_violation_is_still_reported(self):
        artifact = {"tasks": [{"file": "node_modules/@oz/ERC20.sol"}]}
        hits = out_of_scope_references(
            artifact, {"outOfScope": ["node_modules/"]})
        assert len(hits) == 1
        assert hits[0]["at"] == "tasks[0].file"


# ── #3552 — an interface cannot deploy anything ────────────────────────


class TestDeploymentSet:

    def test_an_interface_is_not_a_factory(self):
        source = (
            "interface IMochiVaultFactory {\n"
            "    function createVault(address asset) external returns (address);\n"
            "}\n"
        )
        assert is_deployable_source(source) is False

    def test_a_real_factory_still_is(self):
        assert is_deployable_source(
            "contract MochiVaultFactory { function createVault() external {} }")
        assert is_deployable_source(
            "abstract contract Base { function deployOne() internal {} }")

    def test_a_create2_deployer_is_a_factory(self):
        from audit_core.phases.p0_scoping.deployment_enumeration import (
            _FACTORY_HINT,
        )
        source = (
            "contract Create2BeaconMaker {\n"
            "    constructor(address beacon) {\n"
            "        assembly { return(add(code, 0x20), mload(code)) }\n"
            "    }\n"
            "}\n"
            "contract BeaconProxyDeployer {\n"
            "    function deploy(bytes32 salt) external returns (address a) {\n"
            "        assembly { a := create2(0, add(code, 32), mload(code), salt) }\n"
            "    }\n"
            "}\n"
        )
        assert _FACTORY_HINT.search(source), (
            "the contract that mints every proxy declares no `function "
            "create…`, constructs no `new X{}` and emits no `…Deployed` event"
        )

    def test_a_beacon_edge_is_readable_without_an_rpc(self):
        source = (
            "contract MochiVaultFactory {\n"
            "    address public beacon;\n"
            "    address public template;\n"
            "}\n"
        )
        pairs = static_proxy_pairs(source, "MochiVaultFactory.sol")
        assert len(pairs) == 1
        assert pairs[0].proxyType == "beacon"
        assert pairs[0].proxy == "beacon"
        assert pairs[0].implementation == "template"
        assert pairs[0].source.startswith("source:")

    def test_a_contract_with_only_one_half_yields_no_pair(self):
        assert static_proxy_pairs("contract V { address public beacon; }", "V") == []
        assert static_proxy_pairs("contract V { address public template; }", "V") == []


# ── #3553 — "deps not installed" is not "does not compile" ─────────────


class TestBuildAttribution:

    def test_missing_dependencies_are_named(self, tmp_path):
        (tmp_path / "package.json").write_text("{}")
        installed, reason = dependencies_installed(tmp_path, "hardhat")
        assert installed is False
        assert "not installed" in reason
        assert "UNKNOWN" in reason
        assert "not evidence that it does not" in reason

    def test_installed_dependencies_pass_the_gate(self, tmp_path):
        (tmp_path / "package.json").write_text("{}")
        (tmp_path / "node_modules").mkdir()
        assert dependencies_installed(tmp_path, "hardhat") == (True, "")

    def test_a_project_declaring_nothing_has_nothing_missing(self, tmp_path):
        assert dependencies_installed(tmp_path, "hardhat")[0] is True

    def test_an_unknown_toolchain_is_never_blocked(self, tmp_path):
        assert dependencies_installed(tmp_path, "soroban")[0] is True

    def test_the_status_separates_the_four_causes(self):
        assert build_status("build failed to compile") == "failed"
        assert build_status(
            "build not verified: dependencies are not installed (no "
            "node_modules under x), so the build was NOT ATTEMPTED"
        ) == "not-attempted"
        assert build_status("build compiles; reproducibility not verified") == (
            "compiles")
        assert build_status("build not verified: `forge build` timed out") == (
            "not-verified")


# ── #3554 / #3555 — a determined field, and one denominator ────────────


def test_the_rubric_follows_the_platform():
    from audit_core.models import ScopeArtefact
    from audit_core.phases.p0_scoping.scope_recon import _fill_severity_rubric

    scope = ScopeArtefact()
    scope.engagement.platform = "code4rena"
    _fill_severity_rubric(scope)
    assert scope.severityRubric == "code4rena"


def test_an_unknown_platform_names_the_default_rather_than_nothing():
    from audit_core.models import ScopeArtefact
    from audit_core.phases.p0_scoping.scope_recon import _fill_severity_rubric

    scope = ScopeArtefact()
    scope.engagement.platform = "some-private-client"
    _fill_severity_rubric(scope)
    assert scope.severityRubric == "default", (
        "'no platform rubric applies' must be distinguishable from 'we never "
        "filled this in'"
    )


def test_the_preflight_is_reconcilable_against_the_ledger():
    """#3555 — the checklist advertised 15 and `phase_status` expected 13, so a
    run could close Phase 0 having never probed the toolchain."""
    p0 = {name for name, _cli, phase in TOOLS if phase == "p0"}
    assert {"tools_report", "check_external_server_env"} <= p0
    checklist = (
        __import__("pathlib").Path(".claude/skills/p0-scope/checklist.md")
        .read_text()
    )
    assert f"## MCP tools ({len(p0)})" in checklist, (
        "one denominator: the checklist an agent reads and the ledger the gate "
        "enforces are generated from the same registry"
    )
