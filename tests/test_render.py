"""Tests for audit_core.render — Markdown rendering of JSON artefacts."""

from __future__ import annotations

import pytest

from audit_core import models
from audit_core.render import _RENDERERS, render

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _non_empty_md(name: str, data: dict) -> str:
    md = render(name, data)
    assert isinstance(md, str)
    assert len(md) > 0, f"render({name!r}) returned empty"
    return md


class TestTableCellEscaping:
    """A `|` or newline in ordinary detector text must not corrupt a GFM table."""

    def test_pipe_and_newline_escaped_in_cell(self):
        from audit_core.render import _table

        md = _table(["A", "B"], [["x | y", "l1\nl2"]])
        rows = [ln for ln in md.splitlines() if ln.startswith("|")]
        # header, separator, then the single data row — the literal pipe is
        # escaped (one cell, not two) and the newline is flattened to a space.
        assert rows[2] == r"| x \| y | l1 l2 |"

    def test_pipe_in_finding_description_keeps_table_shape(self):
        art = {"runs": [{"tool": "slither", "command": "c", "pathFilters": [],
            "findings": [{"detector": "reentrancy", "severity": "high",
                          "file": "V.sol", "line": 1,
                          "description": "reorder a | b", "confidence": "low"}]}]}
        md = render("static-analysis.json", art)
        row = next(ln for ln in md.splitlines() if ln.startswith("| high"))
        assert r"a \| b" in row  # escaped → GFM sees one description cell

    def test_backslash_before_pipe_stays_one_cell(self):
        from audit_core.render import _table

        # A literal backslash right before a pipe must not combine with the
        # escaper into `\\|` (an escaped backslash + a still-live pipe that ends
        # the cell). Escaping backslashes first yields `\\\|` — one intact cell.
        md = _table(["A", "B"], [[r"a\|b", "ok"]])
        rows = [ln for ln in md.splitlines() if ln.startswith("|")]
        assert rows[2] == r"| a\\\|b | ok |"


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

class TestRegistry:
    def test_all_artifacts_have_renderers(self):
        expected = {
            "scope.json", "provenance.json", "target-profile.json",
            "effort-estimate.json", "deployment-set.json", "targets.json",
            "sbom.json",
            "engagement-terms.json", "intake.json",
            "environment.json", "fingerprint.json", "skeleton.json", "actors.json",
            "value-flow.json", "attack-surface.json", "recon.json",
            "visualizations.json", "graph-analysis.json",
            # zk-provenance.json is a declared p1 artefact; this set used to
            # omit it, pinning the "no renderer, so no .md is ever written"
            # bug in place. (#3230)
            "zk-provenance.json",
            "fork-delta.json", "reaudit-delta.json",
            "composability-assumptions.json", "token-compatibility.json",
            "read-only-reentrancy.json",
            "threat-model.json", "checklist.json", "invariants.json",
            "adversary-hypotheses.json",
            "vm-semantic-diff.json", "message-lifecycle.json",
            "config-interactions.json", "oapp-integration-misuse.json",
            "cross-chain-code-scan.json", "assumption-liveness.json",
            "scenario-harnesses.json", "state-machine-analysis.json",
            "static-analysis.json", "triage.json", "coverage-analysis.json",
            "review-prep.json", "review-workspace.json",
            "findings.json", "suspicious-sites.json",
            "exploit-candidates.json", "untested-invariants.json",
            "async-composition.json", "lifecycle-review.json",
            "business-logic-review.json",
            "test-prep.json", "invariant-derivation.json",
            "correlation.json", "taint.json",
            "optimal-exploit-chains.json", "economic-optimum.json",
            "attack-scenarios.json", "invariant-discharge.json",
            "test-workspace.json", "test-results.json",
            "mutation-results.json", "gas-dos.json", "fork-testing.json",
            "incentive-simulation.json",
            "exploit-prep.json", "exploit-validation.json", "validated-findings.json",
            "economic-modeling.json", "exploit-chains.json",
            "profitability-ledger.json",
            "economic-attack-paths.json",
            "author-field-tasks.json",
            "author-field-proposals.json",
            "finding-proposal-tasks.json",
            "finding-proposals-applied.json",
            "severity-decision-tasks.json",
            "severity-decisions-applied.json",
            "report-writeup-tasks.json",
            "report-writeups-applied.json",
            "rootcause-verdict-tasks.json",
            "rootcause-verdicts.json",
            "severity-prep.json", "severity-calibration.json", "triaged-findings.json",
            "report-prep.json", "report-validation.json", "report.json",
            "coverage.json",
            "disclosure.json",
            "remediation.json",
            # The sweep's view landed with the renderer registration (#2464,
            # #2484); its body lives in the producing module.
            "surface-sweep.json",
            # p4 briefing + convergence (#3298, #3299).
            "lane-briefing.json",
            "lane-convergence.json",
            # p5 differential + metamorphic (#3301, #3303), and the
            # reference-implementation cross-check whose oracle is an
            # independent exact reimplementation (#3371).
            "differential-harness.json",
            "reference-differential.json",
            "metamorphic.json",
            # p5 scenario seed sequences (#3320) — the artefact existed before
            # the module was reachable from any tool, so it had no renderer and
            # would have written JSON with no .md sibling.
            "scenario-seeds.json",
            # Real-bug benchmark (#3305).
            "bugbench.json",
            # p5 cross-phase invariant consolidation (#3312) and the suite it
            # compiles into (#3313).
            "invariants-consolidated.json",
            "invariant-suite.json",
            # The only cross-chain harness in the pipeline, and the only one of
            # its p5 siblings that was never rendered, so whether it was
            # scaffolded / wired / not-applicable was raw-JSON-only (#3370).
            "two-instance-harness.json",
            # The three p2 ASP optimizers, wired (#3376, #3377, #3378).
            "mitigation-cutset.json",
            "privilege-minimization.json",
            "review-allocation.json",
            # The design-level model-checking track, wired into p2 (#3362), and
            # the design-to-code lowering it feeds in p5 (#3355).
            "design-model-check.json",
            "temporal-invariants.json",
            # p5 assume-guarantee: interface contracts + discharge (#3364) and
            # the cross-chain A-G pair (#3366).
            "interface-contracts.json",
            "bridge-interface-contracts.json",
            # p10 monitor lowering: patterns, then backend configs (#3367).
            "monitor-patterns.json",
            "compiled-monitors.json",
            # The declarative layer, wired (#3367): SolQL (#2067), the
            # missing-mechanism family (#2071), the backend-equivalence
            # pre-flight (#2078).
            "solql.json",
            "negative-space.json",
            "rule-equivalence.json",
            # p4 single-writer shard merge (#3330) and the p5 kill-rate of the
            # generated invariants (#3372).
            "lane-shard-merge.json",
            "invariant-kill-rate.json",
            # The Pareto frontier over the exploit set (#3367, #2095).
            "exploit-frontier.json",
            # The execution-backed chain fork-verifier's artefact (#3698).
            "chain-verification.json",
            # Budgeted monitor placement (#3367, #2092).
            "monitor-placement.json",
            # Concolic seeds past the coverage wall (#3367, #2112).
            "concolic-seeds.json",
            # Mechanical remediation patches (#3367, #2098).
            "autofix-patch.json",
            # The monotonicity domain (#3367, #3101).
            "monotonicity.json",
            # The gas deliverable, rendered standalone because Code4rena and
            # CodeHawks award and judge the gas pot separately (#3674).
            "gas-optimizations.json",
            # The 0B scope reconciliation. #3078 moved the body next to its
            # producer and never added the dispatch entry, so the artefact that
            # argues the scope boundary shipped without a .md (#3700).
            "scope-conflicts.json",
        }
        assert set(_RENDERERS.keys()) == expected

    def test_unknown_artifact_returns_empty(self):
        assert render("nonexistent.json", {}) == ""


# ---------------------------------------------------------------------------
# Phase 0
# ---------------------------------------------------------------------------

class TestScope:
    def test_empty(self):
        md = _non_empty_md("scope.json", {})
        assert "# Scope" in md

    def test_populated(self):
        data = {
            "engagement": {"client": "Acme", "type": "competition"},
            "target": {"repository": "acme/vault", "commit": "abc123", "branch": "main", "framework": "foundry"},
            "inScope": ["src/Vault.sol", "src/Router.sol"],
            "outOfScope": ["test/"],
            "actors": [{"name": "owner", "trustLevel": "high", "powers": ["pause", "upgrade"]}],
            "dependencies": [{"name": "openzeppelin", "version": "5.0", "type": "npm"}],
            "upgradeModel": "UUPS",
            "previousAudits": [{"auditor": "Trail of Bits", "date": "2025-01", "url": "https://example.com"}],
            "assumptions": ["Oracle is trusted"],
        }
        md = _non_empty_md("scope.json", data)
        assert "acme/vault" in md
        assert "`abc123`" in md
        assert "Vault.sol" in md
        assert "owner" in md
        assert "UUPS" in md
        assert "Trail of Bits" in md

    @pytest.mark.parametrize("key", ["engagement", "target", "source", "inScope",
                                     "actors", "dependencies", "previousAudits"])
    def test_present_but_null_field_does_not_crash(self, key):
        # `record_engagement_source` only rewrites `engagement` when the bounty
        # host is recognised, so a scope.json carrying `"engagement": null`
        # reaches the renderer — and `validate._compatible` declares a null
        # actual to be a field left unset. The Phase-0.0 `engagement_source`
        # tool used to raise AttributeError instead of writing scope.md. (#2885)
        md = render("scope.json", {key: None})
        assert "# Scope" in md


class TestIntake:
    def test_engagement_source_provenance_reaches_the_markdown(self):
        # `build_questionnaire` seeds the engagement entry point specifically so
        # the provenance of *how* the target was found travels with the audit —
        # the renderer's hardcoded 7-key whitelist dropped all three URLs, and
        # would silently drop any future questionnaire field too. (#2983)
        md = _non_empty_md("intake.json", {"questionnaire": {
            "client": "Acme",
            "bountyCompetitionUrl": "https://cantina.xyz/competitions/x",
            "githubRepoUrl": "https://github.com/o/r",
            "platform": "cantina",
            "someNewFieldAddedLater": "kept",
        }})
        assert "cantina.xyz/competitions/x" in md
        assert "github.com/o/r" in md
        assert "someNewFieldAddedLater" in md


class TestDeploymentSet:
    def test_same_address_map_reaches_the_markdown(self):
        # The CREATE2 multi-chain grouping Phase 2's world model and Phase 5's
        # two-instance harness are built on was produced but never rendered.
        # (#3029)
        md = _non_empty_md("deployment-set.json", {"sameAddressMap": [
            {"address": "0xabc", "chains": ["arbitrum", "ethereum"],
             "kind": "vault", "likelyCreate2": True}]})
        assert "Same address across chains (1)" in md
        assert "0xabc" in md
        assert "arbitrum, ethereum" in md
        assert "Yes" in md


class TestProvenance:
    def test_empty(self):
        md = _non_empty_md("provenance.json", {})
        assert "# Provenance" in md

    def test_populated(self):
        data = {
            "commit": "abc123",
            "commitVerified": True,
            "buildReproducible": True,
            "deployedBytecodeMatch": False,
            "submodules": [{"path": "lib/oz", "pinnedTo": "v5.0", "verified": True}],
            "vendoredDeps": [{"path": "lib/custom", "locallyModified": True, "diffSummary": "+5 -2"}],
            "generatedFiles": ["abi/Vault.json"],
            "notes": "Build uses custom plugin",
        }
        md = _non_empty_md("provenance.json", data)
        assert "abc123" in md
        assert "Yes" in md  # commitVerified
        assert "lib/oz" in md
        assert "Build uses custom plugin" in md


class TestTargetProfile:
    def test_empty(self):
        md = _non_empty_md("target-profile.json", {})
        assert "# Target Profile" in md


# ---------------------------------------------------------------------------
# Phase 1
# ---------------------------------------------------------------------------

class TestEnvironment:
    # The fixture is built from the producer's own model, so the renderer can
    # never again drift onto key names the artifact does not have. (#2946, #2949)
    def test_populated(self):
        env = models.Environment(
            framework="foundry",
            compilerVersions=["0.8.24"],
            optimizer=models.Optimizer(enabled=True, runs=200),
            viaIR=True,
            buildSuccess=True,
            buildWarnings=["unused local"],
            testResults=models.TestResults(passed=40, failed=1, skipped=1),
            coverage=models.Coverage(zeroCoverage=["src/Vault.sol"]),
            chainChecks=models.ChainChecks(targetChains=["mainnet"], push0Risk=True),
        )
        md = _non_empty_md("environment.json", env.to_dict())
        assert "0.8.24" in md
        assert "200 runs" in md
        assert "**Total:** 42" in md
        assert "src/Vault.sol" in md
        assert "**PUSH0 risk:** Yes" in md
        assert "unused local" in md

    def test_unmeasured_optimizer_does_not_render_as_disabled(self):
        # `optimizer: null` is "nothing read the setting", and the renderer said
        # "**Optimizer:** disabled" — the unset default reaching a human reader
        # as a statement about the target. (#3699)
        env = models.Environment(
            framework="none (verified source fetched from an explorer)",
            compilerVersions=["0.8.15"],
            optimizerSource="not-measured-no-build-config",
        )
        md = _non_empty_md("environment.json", env.to_dict())
        assert "**Optimizer:** not measured" in md
        assert "not-measured-no-build-config" in md
        assert "**Optimizer:** disabled" not in md


class TestFingerprint:
    # Built from `models.Fingerprint`, not a hand-written dict: the old fixture
    # fed phantom keys (`protocolCategory`, `testScan.testFileCount`, …) that no
    # producer emits, so it passed while the real pipeline rendered zeros.
    # (#2951, #2955)
    def test_populated(self):
        fp = models.Fingerprint(
            protocol="Acme",
            category="lending",
            framework="foundry",
            chains=["mainnet"],
            upgradeModel="UUPS",
            scope=models.Scope(contracts=["a.sol"], nsloc=3400, sourceContracts=12),
            ercsDetected=["ERC-20", "ERC-4626"],
            dependencies=[models.Dependency(name="oz", type="npm",
                                            bugFamilies=["reentrancy"])],
            testScan=models.SuiteScan(testCount=42, invariantTestCount=3,
                                      forkTestCount=5, adversarialTestsExist=True),
            unusualPatterns=["assembly in withdraw"],
        )
        md = _non_empty_md("fingerprint.json", fp.to_dict())
        assert "lending" in md
        assert "ERC-4626" in md
        assert "reentrancy" in md
        assert "**nSLOC:** 3400" in md
        assert "**Tests:** 42" in md
        assert "**Invariant Tests:** 3" in md
        assert "**Fork Tests:** 5" in md
        assert "UUPS" in md
        assert "assembly in withdraw" in md


class TestActors:
    def test_populated(self):
        data = {
            "authModel": "role-based",
            "actors": [{"name": "admin", "trustLevel": "high", "functions": ["pause"], "modifiers": ["onlyOwner"]}],
        }
        md = _non_empty_md("actors.json", data)
        assert "admin" in md
        assert "onlyOwner" in md


class TestValueFlow:
    # Fed from `models.ValueFlow`, so the renderer's key names are pinned to
    # the producer's. The old fixture used `custody`/`mevExposure.sandwich`,
    # which no producer emits. (#2959, #2962)
    def test_populated(self):
        vf = models.ValueFlow(
            valueCustody=models.ValueCustody(direct=["Vault.sol"]),
            tokenSurface=models.TokenSurface(erc20s=["USDC", "WETH"],
                                             nativeEth=True, erc721=True),
            mevExposure=models.MevExposure(sandwichTargets=["swap"],
                                           frontrunTargets=["liquidate"]),
        )
        md = _non_empty_md("value-flow.json", vf.to_dict())
        assert "Token Surface" in md
        assert "Value Custody" in md
        assert "Vault.sol" in md
        assert "native ETH" in md
        assert "**Sandwich (1):** swap" in md
        assert "**Frontrun (1):** liquidate" in md


class TestAttackSurface:
    # The ranked review targets live under `attackSurface`, not `entries`; the
    # old fixture asserted against a key the module never emits. (#2965, #2969)
    def test_populated(self):
        asf = models.AttackSurface(
            attackSurface=[models.AttackSurfaceEntry(
                target="Vault.deposit", priority="high", rationale="value entry")],
            asyncBoundaries=[models.AsyncBoundary(pattern="bridge-message",
                                                  files=["src/B.sol"])],
            lifecycle=[models.LifecycleState(state="Paused", files=["src/V.sol"])],
            invariants=["totalSupply == sum(balanceOf)"],
            gaps=["Q10: none flagged"],
            questionsAnswered=17,
            testCoverage=models.CoverageAnalysis(
                lowBranchCoverage=[models.CoverageBranchEntry(
                    contract="Vault.sol", branch=40.0, statement=60.0)]),
        )
        md = _non_empty_md("attack-surface.json", asf.to_dict())
        assert "Vault.deposit" in md
        assert "value entry" in md
        assert "40" in md
        assert "bridge-message" in md
        assert "Paused" in md
        assert "totalSupply == sum(balanceOf)" in md
        assert "Q10: none flagged" in md
        assert "**Questions answered:** 17" in md


class TestRecon:
    def test_populated(self):
        data = {
            "previousAudits": [{"auditor": "Spearbit", "date": "2025-03", "url": "", "keyFindings": ["Reentrancy in withdraw"]}],
            "relatedExploits": [{"protocol": "Euler", "date": "2023-03", "category": "flash-loan", "relevance": "high"}],
            "activeBountyProgram": True,
        }
        md = _non_empty_md("recon.json", data)
        assert "Spearbit" in md
        assert "Euler" in md


class TestVisualizations:
    def test_populated(self):
        data = {
            "callGraphs": [{"tool": "surya", "scope": "Vault.sol", "format": "dot", "path": "viz/cg.dot"}],
            "storageMaps": [{"tool": "sol2uml", "contract": "Vault", "format": "svg", "path": "viz/storage.svg"}],
            "cfgs": [{"tool": "slither", "address": "0x123", "format": "dot", "path": "viz/cfg.dot"}],
        }
        md = _non_empty_md("visualizations.json", data)
        assert "surya" in md
        assert "Call Graphs" in md
        assert "Storage Maps" in md

    def test_dfgs_are_rendered(self):
        # `viz_arch_extraction` produces dfgs and `graph_analysis` consumes
        # them, but the renderer's second section list omitted the key, so the
        # DFG section never appeared. (#2814)
        data = {"dfgs": [{"tool": "heimdall", "address": "0xabc",
                          "format": "dot", "path": "viz/dfg.dot"}]}
        md = _non_empty_md("visualizations.json", data)
        assert "DFGs (1)" in md
        assert "viz/dfg.dot" in md


# ---------------------------------------------------------------------------
# Phase 2
# ---------------------------------------------------------------------------

class TestThreatModel:
    def test_populated(self):
        data = {
            "protocol": "Vault",
            "auditor": "ik",
            "date": "2026-04",
            "trustBoundaries": [{"name": "oracle", "crossingData": "price feed", "validation": "chainlink", "riskLevel": "high"}],
            "riskClusters": [{"name": "withdrawal", "description": "All redeem paths", "risks": ["rounding", "reentrancy"]}],
            "topBugClasses": [{"bugClass": "reentrancy", "rationale": "External calls before state update"}],
            "reviewQueue": [{"priority": 1, "entryPoint": "withdraw()", "accessControl": "none"}],
            "hypotheses": [{"hypothesis": "Rounding favors attacker", "riskCluster": "withdrawal", "testStrategy": "fuzz"}],
            "privilegeMatrix": [{"actor": "owner", "function": "pause()", "instant": True, "timelocked": False, "canSteal": False, "canFreeze": True, "canBrick": False}],
            "attackTrees": [{
                "id": "AT-1", "protocolType": "lending",
                "root": {"goal": "Drain vault", "type": "OR", "feasibility": "medium", "mitigated": False, "children": [
                    {"goal": "Flash loan attack", "type": "LEAF", "feasibility": "high", "mitigated": False, "children": []},
                ]},
            }],
        }
        md = _non_empty_md("threat-model.json", data)
        assert "Vault" in md
        assert "oracle" in md
        assert "reentrancy" in md
        assert "withdraw()" in md
        assert "Drain vault" in md
        assert "Flash loan attack" in md


class TestInvariants:
    def test_populated(self):
        data = {
            "accounting": [{"id": "INV-1", "description": "Total shares == sum of deposits", "category": "accounting", "related": ["deposit", "withdraw"]}],
            "authorization": [{"id": "INV-2", "description": "Only owner can pause", "category": "authorization", "related": []}],
        }
        md = _non_empty_md("invariants.json", data)
        assert "INV-1" in md
        assert "Total shares" in md
        assert "Accounting" in md


# ---------------------------------------------------------------------------
# Phase 3
# ---------------------------------------------------------------------------

class TestStaticAnalysis:
    def test_populated(self):
        data = {
            "runs": [{
                "tool": "slither",
                "command": "slither .",
                "findings": [
                    {"detector": "reentrancy-eth", "severity": "high", "file": "Vault.sol", "line": 42, "description": "Reentrancy in withdraw", "confidence": "high"},
                    {"detector": "unused-return", "severity": "medium", "file": "Router.sol", "line": 10, "description": "Unused return value", "confidence": "medium"},
                ],
            }],
            "notes": "Custom detectors enabled",
        }
        md = _non_empty_md("static-analysis.json", data)
        assert "slither" in md
        assert "reentrancy-eth" in md
        assert "Total Findings:** 2" in md

    @pytest.mark.parametrize("payload", [
        {"runs": None},
        {"runs": [{"tool": "slither", "findings": None}]},
        {"runs": [None]},
        {"reentrancyLockScope": {"lockType": "mutex", "guarded": None,
                                 "sharedStateConflicts": None}},
    ])
    def test_null_list_field_does_not_crash(self, payload):
        # `validate._compatible` explicitly declares a null actual valid ("a
        # field left unset"), and `scan_all.fold_into_static_analysis` already
        # uses the `d.get(k) or []` idiom — the renderer raised TypeError.
        # (#2688)
        assert "# Static Analysis" in render("static-analysis.json", payload)

    def test_degraded_run_is_flagged(self):
        # A run where every analyzer crashed used to render byte-identically to
        # a clean run — "empty ≠ clean". (#2690)
        md = render("static-analysis.json", {
            "runs": [{"tool": "slither", "findings": [], "status": "error",
                      "returnCode": 255, "error": "solc not found"}],
            "degraded": True,
        })
        assert "Degraded run" in md
        assert "ERROR (exit 255)" in md
        assert "solc not found" in md
        assert md != render("static-analysis.json", {
            "runs": [{"tool": "slither", "findings": []}]})


class TestTriage:
    def test_populated(self):
        data = {
            "confirmedLeads": [
                {"detector": "slither", "file": "Vault.sol", "line": 42, "matchesRiskCluster": "withdrawal", "reason": "reentrancy", "confidence": 0.9, "category": "reentrancy", "correlationGroup": "G1"},
            ],
            "suspicious": [
                {"detector": "semgrep", "file": "Router.sol", "line": 10, "reason": "unchecked return", "confidence": 0.5, "category": "unchecked", "correlationGroup": "G2"},
            ],
            "dismissed": [
                {"detector": "slither", "file": "Lib.sol", "line": 5, "dismissalReason": "false positive"},
            ],
            "extraReviewTargets": [
                {"file": "Oracle.sol", "function": "getPrice", "reason": "stale price risk"},
            ],
        }
        md = _non_empty_md("triage.json", data)
        assert "Confirmed:** 1" in md
        assert "Suspicious:** 1" in md
        assert "Dismissed:** 1" in md
        assert "Vault.sol" in md
        assert "Oracle.sol" in md

    def test_null_list_field_does_not_crash(self):
        # Same null-tolerance contract as static-analysis.json. (#2688)
        assert "# Triage" in render("triage.json", {"confirmedLeads": None,
                                                    "suspicious": None,
                                                    "dismissed": None,
                                                    "extraReviewTargets": None})

    def test_degraded_triage_is_flagged(self):
        # An empty queue over a degraded upstream analysis is not a clean
        # result, and used to render as one. (#2690)
        base = {"confirmedLeads": [], "suspicious": [], "dismissed": [],
                "extraReviewTargets": [], "notes": ""}
        md = render("triage.json", {**base, "degraded": True})
        assert "Degraded run" in md
        assert md != render("triage.json", base)


class TestCoverageAnalysis:
    def test_populated(self):
        data = {
            "tool": "forge coverage",
            "contractsScanned": 12,
            "zeroCoverage": ["Lib.sol"],
            "lowBranchCoverage": [{"contract": "Vault.sol", "branch": "40%", "statement": "65%"}],
            "summary": {
                "zeroCoverageCount": 1,
                "lowBranchCount": 1,
                "happyPathOnlyCount": 0,
                "criticalTargets": 2,
                "highTargets": 3,
                "zeroCoverageFunctionCount": 5,
                "mutationScore": 0.72,
                "gasOutlierCount": 1,
            },
            "notes": "Mutation testing via gambit",
        }
        md = _non_empty_md("coverage-analysis.json", data)
        assert "forge coverage" in md
        assert "Vault.sol" in md
        assert "0.72" in md


# ---------------------------------------------------------------------------
# Phase 4
# ---------------------------------------------------------------------------

class TestReviewPrep:
    def test_populated(self):
        data = {
            "transferSites": [{"file": "Vault.sol", "line": 55, "function": "withdraw", "transferType": "ERC20", "snippet": "token.transfer(to, amount)"}],
            "authSurface": [{"file": "Vault.sol", "function": "pause", "modifiers": ["onlyOwner"], "stateVarsWritten": ["paused"]}],
            "cveScan": [{"package": "openzeppelin", "version": "4.8.0", "cve": "CVE-2023-1234", "severity": "high", "description": "Reentrancy guard bypass"}],
        }
        md = _non_empty_md("review-prep.json", data)
        assert "withdraw" in md
        assert "CVE-2023-1234" in md


class TestReviewWorkspace:
    def test_populated(self):
        data = {
            "accountingEquations": [{"contract": "Vault", "shareEquation": "shares * rate == assets", "propertyStubs": ["p1"], "suspiciousRounding": ["roundDown"]}],
            "mevSurfaces": [{"function": "swap", "file": "AMM.sol", "line": 100, "missingProtection": "no deadline"}],
            "coverageGaps": {"untestedRiskClusters": ["oracle"], "zeroCoverageFunctions": ["emergencyWithdraw"]},
        }
        md = _non_empty_md("review-workspace.json", data)
        assert "Vault" in md
        assert "swap" in md
        assert "oracle" in md


class TestFindings:
    def test_empty(self):
        md = _non_empty_md("findings.json", {"findings": []})
        assert "No findings" in md

    def test_populated(self):
        data = {"findings": [
            {"id": "F-001", "severity": "High", "title": "Reentrancy",
             "file": "Vault.sol", "line": 42, "lane": "4.1", "status": "open",
             "description": "No CEI pattern", "needsPoc": True},
        ], "notes": "initial pass"}
        md = _non_empty_md("findings.json", data)
        assert "F-001" in md
        assert "Reentrancy" in md
        assert "Vault.sol" in md
        assert "PoC" in md
        assert "initial pass" in md


class TestSuspiciousSites:
    def test_empty(self):
        md = _non_empty_md("suspicious-sites.json", {"sites": []})
        assert "No suspicious" in md

    def test_populated(self):
        data = {"sites": [
            {"file": "Token.sol", "function": "transfer", "reason": "unchecked",
             "lane": "4.3", "severity": "Medium"},
        ]}
        md = _non_empty_md("suspicious-sites.json", data)
        assert "Token.sol" in md
        assert "transfer" in md


class TestExploitCandidates:
    def test_empty(self):
        md = _non_empty_md("exploit-candidates.json", {"candidates": []})
        assert "No exploit" in md

    def test_populated(self):
        data = {"candidates": [
            {"findingId": "F-001", "title": "Reentrancy", "severity": "High",
             "attackPath": "call → reenter", "readyForPoc": True},
        ]}
        md = _non_empty_md("exploit-candidates.json", data)
        assert "F-001" in md
        assert "Yes" in md


class TestUntestedInvariants:
    def test_empty(self):
        md = _non_empty_md("untested-invariants.json", {"invariants": []})
        assert "No untested" in md

    def test_populated(self):
        data = {"invariants": [
            {"id": "UI-001", "description": "totalAssets >= totalDebt",
             "category": "accounting", "source": "spec"},
        ]}
        md = _non_empty_md("untested-invariants.json", data)
        assert "UI-001" in md
        assert "totalAssets" in md


# ---------------------------------------------------------------------------
# Phase 5
# ---------------------------------------------------------------------------

class TestTestPrep:
    def test_populated(self):
        data = {
            "existingSuiteResults": {"framework": "forge", "totalTests": 42, "passed": 40, "failed": 1, "skipped": 1},
            "discoveredInvariants": [{"source": "spec", "property": "totalSupply == sum(balances)", "confidence": "high", "category": "accounting"}],
        }
        md = _non_empty_md("test-prep.json", data)
        assert "forge" in md
        assert "totalSupply" in md


class TestTestWorkspace:
    def test_populated(self):
        data = {
            "handlerScaffolds": [{"contract": "Vault", "functions": ["deposit", "withdraw"], "status": "generated", "scaffoldPath": "test/handlers/Vault.t.sol"}],
            "fuzzCampaigns": [{"tool": "echidna", "targets": ["Vault.sol"], "status": "configured"}],
        }
        md = _non_empty_md("test-workspace.json", data)
        assert "Vault" in md
        assert "echidna" in md


class TestTestResults:
    def test_populated(self):
        data = {
            "testRuns": [{"method": "invariant", "tool": "echidna", "target": "Vault", "result": "pass", "duration": "120s"}],
            "violations": [{"property": "shares > 0", "method": "fuzz", "tool": "medusa", "counterexample": "deposit(0)", "severity": "high"}],
            "provenProperties": [{"property": "no reentrancy", "tool": "echidna", "scope": "Vault"}],
        }
        md = _non_empty_md("test-results.json", data)
        assert "Violations:** 1" in md
        assert "deposit(0)" in md
        assert "no reentrancy" in md


# ---------------------------------------------------------------------------
# Phase 6
# ---------------------------------------------------------------------------

class TestExploitPrep:
    def test_populated(self):
        data = {
            "privilegePreScreen": {"trustedActorCandidates": 2, "untrustedActorCandidates": 5, "unknownActorCandidates": 1},
            "candidates": [{
                "id": "EC-1", "title": "Reentrancy in withdraw",
                "sourcePhase": "3", "sourceId": "CL-1",
                "requiredActor": "attacker", "actorTrustLevel": "untrusted",
                "privilegeFlag": "none", "suggestedClassification": "theft",
                "pocScaffoldPath": "poc/EC1.t.sol",
            }],
        }
        md = _non_empty_md("exploit-prep.json", data)
        assert "EC-1" in md
        assert "Reentrancy" in md
        assert "Untrusted Actor Candidates:** 5" in md


class TestExploitValidation:
    def test_populated(self):
        data = {
            "validatedCandidates": [{"candidateId": "EC-1", "title": "Reentrancy", "verdict": "confirmed", "confidenceSignals": 4, "classificationValidated": True}],
            "compilationResults": [{"candidateId": "EC-1", "compiled": True, "errors": ""}],
        }
        md = _non_empty_md("exploit-validation.json", data)
        assert "confirmed" in md


class TestValidatedFindings:
    def test_populated(self):
        data = {
            "findings": [{
                "id": "F-1", "title": "Reentrancy in withdraw",
                "status": "proven", "classification": "theft",
                "rootCause": "External call before state update",
                "impact": "Drain vault funds",
                "preconditions": ["Attacker has tokens"],
                "callSequence": ["deposit", "withdraw"],
                "invariantViolated": "INV-1",
                "poc": {"file": "poc/F1.t.sol", "command": "forge test --match F1"},
                "economics": {"profitable": True, "capitalRequired": "1 ETH"},
            }],
            "discarded": [{"id": "D-1", "title": "Fake lead", "reason": "Not exploitable"}],
        }
        md = _non_empty_md("validated-findings.json", data)
        assert "Proven:** 1" in md
        assert "Discarded:** 1" in md
        assert "Drain vault" in md
        assert "INV-1" in md


# ---------------------------------------------------------------------------
# Phase 7
# ---------------------------------------------------------------------------

class TestSeverityPrep:
    def test_populated(self):
        data = {
            "findings": [{"findingId": "F-1", "title": "Reentrancy", "impactCategory": "theft", "typicalSeverity": "critical", "accessLevel": "permissionless", "scope": "vault"}],
        }
        md = _non_empty_md("severity-prep.json", data)
        assert "F-1" in md
        assert "critical" in md


class TestSeverityCalibration:
    def test_populated(self):
        data = {
            "findings": [{
                "findingId": "F-1", "title": "Reentrancy",
                "severitySuggestion": "critical",
                "chainDetection": {"isChained": False},
                "conditionAnnotation": {"hasConditions": True, "conditions": ["Needs >0 balance"]},
                "designVsImpl": {"isDesignIssue": False},
                "calibrationWarnings": ["Conditions are realistic"],
            }],
        }
        md = _non_empty_md("severity-calibration.json", data)
        assert "critical" in md
        assert "Conditions are realistic" in md


class TestTriagedFindings:
    def test_populated(self):
        data = {
            "findings": [
                {
                    "id": "F-1", "title": "Reentrancy in withdraw",
                    "severity": "critical", "confidence": "high",
                    "impactCategory": "theft", "access": "permissionless",
                    "scope": "vault", "duration": "permanent",
                    "rootCause": "External call before state update",
                    "impact": "Drain vault funds",
                    "poc": {"file": "poc/F1.t.sol"},
                },
                {
                    "id": "F-2", "title": "Missing deadline check",
                    "severity": "medium", "confidence": "high",
                    "impactCategory": "dos", "access": "permissionless",
                    "scope": "router", "duration": "temporary",
                    "rootCause": "No deadline parameter",
                    "impact": "Transaction can be held indefinitely",
                },
            ],
        }
        md = _non_empty_md("triaged-findings.json", data)
        assert "critical:** 1" in md
        assert "medium:** 1" in md
        assert "Reentrancy in withdraw" in md
        assert "Missing deadline" in md

    # -- #3802: the headline tally counted every record in the artefact --------
    #
    # p7 marks a collapsed cluster member with `duplicateOf` rather than
    # deleting it (#3534) and carries p5 property outcomes / closed records in
    # the same list under `recordKind` (#3348), so the naive tally counted one
    # bug once per instance. A 66-record run rendered "critical: 6" against 2
    # real Criticals. The p8 severity table and HTML pills were fixed in #3801;
    # `triaged-findings.md` is what a human reads BEFORE p8 exists.

    #: One Critical, cluster-collapsed into two more instances; one property
    #: outcome and one closed record, both of which are not gradeable at all.
    _MIXED = {
        "findings": [
            {"id": "CAND-003", "title": "Replayable payout",
             "severity": "critical"},
            {"id": "F-012", "title": "Replay, second instance",
             "severity": "critical", "duplicateOf": "CAND-003"},
            {"id": "F-039", "title": "Replay, third instance",
             "severity": "critical", "duplicateOf": "CAND-003"},
            {"id": "DYN-001", "title": "invariant_INV_099()",
             "severity": "undetermined", "recordKind": "property-violation"},
            {"id": "CAND-009", "title": "Refuted by review",
             "severity": "", "recordKind": "not-a-finding"},
        ],
    }

    def test_duplicate_instances_do_not_inflate_the_tier_count(self):
        md = _non_empty_md("triaged-findings.json", self._MIXED)
        assert "**critical:** 1" in md, (
            "3 records, 1 canonical Critical: counting the two `duplicateOf` "
            "cluster members published 3x the real Critical count"
        )

    def test_non_finding_record_kinds_are_not_a_severity_tier(self):
        md = _non_empty_md("triaged-findings.json", self._MIXED)
        assert "undetermined:** 1" not in md, (
            "a p5 property outcome is not a graded finding (#3348)"
        )
        assert "**:** 1" not in md, (
            "a closed record's severity is deliberately blank; it rendered as "
            "a nameless severity bucket"
        )

    def test_the_record_inventory_accounts_for_every_record(self):
        md = _non_empty_md("triaged-findings.json", self._MIXED)
        assert "1 canonical (counted above)" in md
        assert "2 duplicate instances" in md
        assert "1 property-violation" in md
        assert "1 not-a-finding" in md
        assert "(all 5 listed below)" in md

    def test_nothing_is_dropped_from_the_body(self):
        """Link, never delete: a duplicate carries its own evidence and lane
        attribution, and on a public contest it is what gets compared against
        another researcher's submission. (#3534)"""
        md = _non_empty_md("triaged-findings.json", self._MIXED)
        for record_id in ("CAND-003", "F-012", "F-039", "DYN-001", "CAND-009"):
            assert record_id in md, f"{record_id} vanished from the body"
        assert md.count("## [") == 5

    def test_uncounted_records_are_tagged_at_the_heading(self):
        md = _non_empty_md("triaged-findings.json", self._MIXED)
        assert "duplicate of `CAND-003`, not counted)" in md, (
            "a reader scanning the body must be able to tell which sections "
            "the tier counts refer to"
        )
        assert "property-violation, not counted)" in md
        assert "not-a-finding, not counted)" in md


# ---------------------------------------------------------------------------
# Phase 8
# ---------------------------------------------------------------------------

class TestReportPrep:
    def test_populated(self):
        data = {
            "meta": {"auditor": "ik", "platform": "cantina", "commitHash": "abc123", "date": "2026-04"},
            "findingIds": [{"findingId": "F-1", "assignedId": "H-01", "severity": "critical", "title": "Reentrancy"}],
            "preFilled": [{
                "assignedId": "H-01", "title": "Reentrancy", "severity": "critical",
                "affectedCode": "Vault.sol:42", "rootCause": "CEI violation",
                "impact": "Drain funds", "recommendation": "Use ReentrancyGuard",
            }],
        }
        md = _non_empty_md("report-prep.json", data)
        assert "H-01" in md
        assert "CEI violation" in md


class TestReportValidation:
    def test_populated(self):
        data = {
            "hardeningFlags": [{"assignedId": "H-01", "flag": "weak-poc", "category": "evidence", "suggestion": "Add fork test"}],
            "completenessChecks": [{"assignedId": "H-01", "missingFields": ["recommendation"], "complete": False}],
            "packagingWarnings": [{"assignedId": "H-01", "mistake": "wrong-severity-label", "details": "Says medium but impact is critical"}],
        }
        md = _non_empty_md("report-validation.json", data)
        assert "weak-poc" in md
        assert "recommendation" in md


class TestReport:
    def test_populated(self):
        data = {
            "meta": {"auditor": "ik", "platform": "cantina", "commitHash": "abc123", "date": "2026-04"},
            "executiveSummary": "One critical finding identified.",
            "systemOverview": "ERC-4626 vault with oracle integration.",
            "findings": [{
                "id": "H-01", "title": "Reentrancy", "severity": "critical", "confidence": "high",
                "affectedCode": "Vault.sol:42", "rootCause": "CEI violation",
                "attackScenario": "Attacker calls withdraw reentrantly",
                "impact": "Drain all vault funds",
                "poc": "forge test --match testReentrancy",
                "recommendation": "Use ReentrancyGuard",
            }],
        }
        md = _non_empty_md("report.json", data)
        assert "# Audit Report" in md
        assert "One critical finding" in md
        assert "CEI violation" in md
        assert "testReentrancy" in md


# ---------------------------------------------------------------------------
# Phase 9
# ---------------------------------------------------------------------------

class TestRemediation:
    def test_populated(self):
        data = {
            "fixes": [{"findingId": "H-01", "status": "fixed", "rootCauseAddressed": True, "pocResult": "pass", "regressionResult": "pass"}],
            "deployment": {"bytecodeMatch": True, "commitMatch": True, "proxyWiring": "UUPS", "initializerCalled": True, "parametersCorrect": True},
            "knowledgeCaptured": {"bugPatterns": ["reentrancy-with-value"], "scannerRules": ["custom-cei-check"]},
            "scannerHealth": {"totalRules": 50, "newRulesAdded": 1, "hitRate": "12%"},
        }
        md = _non_empty_md("remediation.json", data)
        assert "H-01" in md
        assert "fixed" in md
        assert "UUPS" in md
        assert "reentrancy-with-value" in md

    def test_9c_statuses_residual_and_signoff(self):
        # The headline 9C deliverables — per-finding statuses, the residual-risk
        # register, and the auditor sign-off (incl. fixReviewLetter) — must all
        # render, plus the folded-in 9B review block.
        data = {
            "fixes": [{"findingId": "H-01", "status": "fix-identified",
                       "rootCauseAddressed": True}],
            "review": {
                "reviews": [{
                    "findingId": "H-02", "fixCategory": "guard-added",
                    "classification": "mitigation",
                    "filesTouched": ["src/Vault.sol"],
                    "storageLayoutSafe": False, "suspicious": True,
                    "suspiciousReasons": ["adds an unguarded delegatecall"],
                    "incompleteFix": True,
                    "incompleteFixLocations": ["Vault.sol:120"],
                    "fixInducedHits": ["reentrancy@Vault.sol:130"],
                    "diffScopedFindings": ["arithmetic@Vault.sol:140"],
                }],
                "regressionRiskNotes": ["H-02: touches shared accounting path"],
                "incompleteFixes": ["H-02"],
                "notes": "one fix rejected on review",
            },
            "statuses": [
                {"findingId": "H-01", "status": "fixed", "verdict": "accept",
                 "note": ""},
                {"findingId": "H-02", "status": "partial", "verdict": "reject",
                 "note": "re-run PoC still succeeds"},
                {"findingId": "M-01", "status": "acknowledged", "verdict": "",
                 "note": ""},
            ],
            "residualRisks": [{
                "findingId": "H-02", "description": "Reentrancy on withdraw",
                "severity": "high", "owner": "Acme", "mitigation": "reject",
            }],
            "signoff": {
                "auditor": "ik", "date": "2026-07", "verifiedCommitRange": "a1b2..c3d4",
                "fixReviewLetter": "Fix review covered 3 finding(s): 1 acknowledged, "
                                   "1 fixed, 1 partial.",
                "signed": False,
            },
        }
        md = _non_empty_md("remediation.json", data)
        # 9B review folded in
        assert "Fix-Diff Review (9B)" in md
        assert "adds an unguarded delegatecall" in md
        assert "H-02: touches shared accounting path" in md
        # 9C statuses table + verdicts
        assert "Remediation Status" in md
        assert "acknowledged" in md
        assert "reject" in md
        # residual-risk register
        assert "Residual-Risk Register" in md
        assert "Reentrancy on withdraw" in md
        # sign-off + fix-review letter
        assert "Sign-off" in md
        assert "a1b2..c3d4" in md
        assert "Fix-Review Letter" in md
        assert "Fix review covered 3 finding(s)" in md

    def test_review_degraded_note(self):
        md = _non_empty_md("remediation.json", {"review": {"degraded": True,
                                                           "reviews": []}})
        assert "Review degraded" in md

    @pytest.mark.parametrize("data", [
        None,
        [],
        "not-a-dict",
        42,
        # nested containers of the wrong type must not crash the renderer
        {"fixes": "oops", "review": [], "statuses": {"a": 1},
         "residualRisks": None, "signoff": "nope", "deployment": 7,
         "operationalReadiness": [], "knowledgeCaptured": "x",
         "scannerHealth": None},
        # list members of the wrong type inside otherwise-valid lists
        {"statuses": ["bad", None, {"findingId": "H-01", "status": "fixed"}],
         "residualRisks": [3, {"findingId": "H-02"}],
         "review": {"reviews": ["bad", {"findingId": "H-03"}],
                    "regressionRiskNotes": [1, "note"]}},
    ])
    def test_malformed_input_never_crashes(self, data):
        md = render("remediation.json", data)
        assert isinstance(md, str)
        assert md.lstrip().startswith("# Remediation")


# ---------------------------------------------------------------------------
# Render from empty data still produces valid Markdown
# ---------------------------------------------------------------------------

class TestAllRenderersWithEmptyData:
    @pytest.mark.parametrize("name", sorted(_RENDERERS.keys()))
    def test_renders_without_error(self, name: str):
        md = render(name, {})
        assert isinstance(md, str)
        assert len(md) > 0
        # Should start with a Markdown heading
        assert md.lstrip().startswith("#")


# ── #2199 / #2197 / #2203 — fields that reached no reader ───────────────


class TestReportRenderGaps:
    """Four per-finding fields were computed, stored in report.json, and
    rendered by neither the Markdown nor the HTML path. (#2199, #2197)"""

    _REPORT = {
        "meta": {"scope": "Vault", "toolsUsed": ["slither", "echidna"]},
        "findings": [{
            "id": "H-01", "title": "Reentrancy", "severity": "High",
            "confidence": "high", "rootCause": "no guard",
            "description": "The withdraw path re-enters before state is written.",
            "cwe": "CWE-284", "swc": "SWC-107",
            "mergedFrom": ["S-1", "M-1"],
            "disclosure": {"track": "coordinated", "embargoDays": 30,
                           "publicOn": "2026-02-01", "safeHarbor": "Immunefi v2"},
        }],
    }

    def _md(self) -> str:
        return render("report.json", self._REPORT)

    def test_description_is_rendered(self):
        assert "re-enters before state is written" in self._md()

    def test_cwe_and_swc_tags_are_rendered(self):
        md = self._md()
        assert "CWE-284" in md
        assert "SWC-107" in md

    def test_merged_from_is_rendered(self):
        assert "Corroborated by:" in self._md()
        assert "S-1, M-1" in self._md()

    def test_disclosure_block_is_rendered(self):
        md = self._md()
        assert "coordinated" in md
        assert "2026-02-01" in md

    def test_severity_table_is_rendered(self):
        # docs/reporting.md and the report-writer brief both promise a
        # calibrated severity table (counts by tier); Markdown emitted none.
        md = self._md()
        assert "Severity Summary" in md
        assert "| High | 1 |" in md or "High" in md

    def test_tools_run_appendix_is_rendered(self):
        md = self._md()
        assert "Appendix: Tools Run" in md
        assert "echidna" in md

    def test_a_finding_without_the_new_fields_still_renders(self):
        md = render("report.json", {"findings": [
            {"id": "L-01", "title": "x", "severity": "Low"},
        ]})
        assert "L-01" in md
        assert "Corroborated by:" not in md
        assert "Disclosure:" not in md


class TestSeverityTableCountsCanonicalOnly:
    """The Severity Summary and Findings heading must count CANONICAL findings,
    not every record. A record carrying a non-empty `duplicateOf` is a linked
    instance (p7 clustering), never a distinct finding. The Markdown severity
    table and both `Findings (N)` headings used to iterate all records, so a run
    with 79 records / 56 canonical rendered "High 6 / Total 79" while the
    authored exec summary said "3 High / 56 canonical": two contradictory
    headline counts in one document. (#3801)"""

    # 3 canonical High, 2 canonical Medium, and 2 High duplicate instances that
    # must not inflate the High tier or the total.
    _REPORT = {
        "meta": {"scope": "Vault"},
        "executiveSummary": "3 High, 2 Medium across 5 canonical findings.",
        "findings": [
            {"id": "H-01", "title": "a", "severity": "High"},
            {"id": "H-02", "title": "b", "severity": "High"},
            {"id": "H-03", "title": "c", "severity": "High"},
            {"id": "M-01", "title": "d", "severity": "Medium"},
            {"id": "M-02", "title": "e", "severity": "Medium"},
            {"id": "H-04", "title": "dup", "severity": "High",
             "duplicateOf": "H-01"},
            {"id": "H-05", "title": "dup2", "severity": "High",
             "duplicateOf": "H-02"},
        ],
    }

    def test_markdown_severity_rows_and_total_are_canonical(self):
        md = render("report.json", self._REPORT)
        # Canonical High is 3, not 5 (the two duplicates are excluded).
        assert "| High | 3 |" in md
        assert "| High | 5 |" not in md
        assert "| Medium | 2 |" in md
        # Total counts canonical findings only.
        assert "| **Total (canonical)** | **5** |" in md
        assert "**7**" not in md
        # Duplicates are surfaced, not silently dropped.
        assert "| Duplicate instances | 2 |" in md

    def test_markdown_findings_heading_is_canonical(self):
        md = render("report.json", self._REPORT)
        assert "Findings (5, +2 duplicate instances listed inline)" in md
        assert "Findings (7)" not in md
        # The duplicate records are still rendered inline (link, never delete).
        assert "Duplicate of:" in md
        assert "dup" in md

    def test_html_pills_and_heading_are_canonical(self):
        from audit_core.render import render_html
        html = render_html("report.json", self._REPORT)
        assert "3 High" in html
        assert "5 High" not in html
        assert "2 duplicate instances" in html
        assert "Findings (5, +2 duplicate instances listed inline)" in html
        assert "Findings (7)" not in html

    def test_all_duplicate_report_still_renders_a_table(self):
        # A degenerate all-duplicate report must still render a summary rather
        # than an empty section.
        md = render("report.json", {"findings": [
            {"id": "H-02", "title": "dup", "severity": "High",
             "duplicateOf": "H-01"},
        ]})
        assert "Severity Summary" in md
        assert "| Duplicate instances | 1 |" in md
        assert "Findings (0, +1 duplicate instances listed inline)" in md


# ── #2200 — report-prep / report-validation render their whole artefact ──


def test_report_prep_renders_submission_pre_sort_flags():
    """8A.5's flags existed only inside report-prep.json: the renderer omitted
    `submissionPreSort` entirely and `build_submission_order` strips them on the
    way into report.json. (#2200)"""
    md = render("report-prep.json", {
        "meta": {"scope": "Vault", "methodology": "manual + static",
                 "toolsUsed": ["slither"],
                 "coverageLimitations": ["dynamic analysis did not run"]},
        "platformTemplate": "markdown-c4",
        "submissionPreSort": ["H-01 [low-confidence-review; possible-duplicate:M-03]",
                              "M-01"],
    })
    assert "Submission Pre-Sort" in md
    assert "low-confidence-review" in md
    assert "possible-duplicate:M-03" in md
    assert "markdown-c4" in md
    assert "manual + static" in md
    assert "dynamic analysis did not run" in md


def test_report_validation_renders_platform_compliance_and_rebuttals():
    """`platformCompliance` (8B.4) was not rendered at all, and `disputePrep`
    rendered only `likelyCounterarguments`, dropping `rebuttalTemplates`. (#2200)"""
    md = render("report-validation.json", {
        "platformCompliance": [
            {"assignedId": "H-01", "compliant": False,
             "issues": ["Code4rena requires inline PoC for High/Critical findings"]},
            {"assignedId": "M-01", "compliant": True, "issues": []},
        ],
        "disputePrep": [{
            "assignedId": "H-01",
            "likelyCounterarguments": ["admin is trusted"],
            "rebuttalTemplates": ["The role is not timelocked, so..."],
        }],
    })
    assert "Platform Compliance" in md
    assert "requires inline PoC" in md
    assert "The role is not timelocked" in md


def test_recon_renders_git_history_spec_drift_and_sources():
    # `_render_recon` emitted only previousAudits/relatedExploits/
    # activeBountyProgram, so the TODO/FIXME/HACK markers `run_doc_recon`
    # scans even without a `.git` dir (#953), the spec-drift items and the
    # README/whitepaper paths it read were all dropped from recon.md — the
    # auditor's human-readable deliverable hid developer-flagged concerns the
    # producer went out of its way to collect. (#3225)
    md = render("recon.json", {
        "gitHistory": {
            "recentChanges": ["a1b2c3 rework fee accrual"],
            "contributorCount": 4,
            "todoFixmeHack": ["Vault.sol:88: TODO check rounding before launch"],
        },
        "specDrift": [{
            "docSource": "README.md", "claim": "withdrawals are instant",
            "actual": "7-day timelock", "severity": "medium",
            "location": "Vault.sol:210",
        }],
        "specDriftSources": {
            "readme": "README.md", "whitepaper": "docs/wp.pdf",
            "mismatches": ["fee stated as 0.3%, code uses 0.5%"],
        },
        "activeBountyProgram": False,
    })
    assert "Git History" in md
    assert "**Contributors:** 4" in md
    assert "TODO check rounding before launch" in md
    assert "a1b2c3 rework fee accrual" in md
    assert "Spec Drift (1)" in md
    assert "7-day timelock" in md
    assert "Spec-Drift Sources" in md
    assert "docs/wp.pdf" in md
    assert "fee stated as 0.3%" in md


def test_recon_tolerates_null_recon_subobjects():
    # A present-but-null `gitHistory`/`specDriftSources` is "a field left
    # unset" per validate._compatible; the new sections must degrade, not
    # raise part-way through building the markdown. (#3225)
    md = render("recon.json", {
        "gitHistory": None, "specDrift": None, "specDriftSources": None,
        "activeBountyProgram": True,
    })
    assert "Git History" not in md
    assert "Active Bounty Program:** Yes" in md


def test_graph_analysis_sinks_table_has_no_dead_type_column():
    # `CallGraphSink` is only {function, contract} and nothing emits a
    # `sinkType`, so the Sinks table's "Type" column was blank on every row —
    # reading to an auditor as "sink type unknown" rather than "no such
    # field". (#3228)
    md = render("graph-analysis.json", {
        "callGraph": {"sinks": [{"function": "transfer", "contract": "Vault"}]},
    })
    header = next(ln for ln in md.splitlines() if ln.startswith("| Function"))
    assert header == "| Function | Contract |"
    assert "| transfer | Vault |" in md


def test_scope_conflicts_dispatches_to_its_producer_owned_renderer():
    # #3078 moved the scope-conflicts body next to the producer that owns the
    # schema and left render.py "only to dispatch to it" — but no `_RENDERERS`
    # entry was ever added, so render() returned "" and both writers read that
    # as "no renderer, JSON only". scope-conflicts.json was the one artefact in
    # p0_scoping/ with no .md sibling, and it is the one an auditor hands the
    # client to argue the scope boundary. Membership alone is not the test: the
    # entry has to reach the producer's body. (#3700)
    md = _non_empty_md("scope-conflicts.json", {
        "outOfScopeReferenced": [{
            "referencedFile": "src/Lib.sol",
            "referencedBy": ["src/Vault.sol"],
            "kind": "out-of-scope-referenced",
            "suggestion": "add to in-scope: imported by in-scope code",
            "note": "",
        }],
        "dependencyReconciliation": [],
        "boundarySuggestions": [],
        "notes": "Scanned 1 in-scope source file.",
    })
    assert "# Scope Conflicts" in md
    assert "src/Lib.sol" in md
    # the notes string is the "empty != clean" signal and must survive dispatch
    assert "Scanned 1 in-scope source file." in md


def test_zk_provenance_renders_and_keeps_unknown_verdicts_unknown():
    # zk-provenance.json had no `_RENDERERS` entry, so render() returned ""
    # and no zk-provenance.md was ever written — the vkMatch verdict, the
    # whole point of the check, was readable only as raw JSON. An unproven
    # "unknown" verdict must render as Unknown, never collapse to "No".
    # (#3230)
    md = _non_empty_md("zk-provenance.json", {
        "circuitHash": "unknown", "regeneratedVkHash": "unknown",
        "deployedVkHash": "unknown", "vkMatch": "unknown",
        "ceremonyVerified": "unknown", "degraded": True, "notes": "",
    })
    assert "ZK Verifier-Key Provenance" in md
    assert "Degraded run" in md
    assert "| VK match | Unknown |" in md
    assert "| Ceremony verified | Unknown |" in md
    assert "| VK match | No |" not in md


def test_zk_provenance_renders_a_proven_mismatch():
    # A real, proven verifier-key mismatch must render as an explicit "No"
    # with both hashes, and carry no degradation banner. (#3230)
    md = _non_empty_md("zk-provenance.json", {
        "circuitHash": "0xc1", "regeneratedVkHash": "0xaa",
        "deployedVkHash": "0xbb", "vkMatch": False,
        "ceremonyVerified": True, "degraded": False,
        "notes": "deployed verifier predates the current circuit",
    })
    assert "| VK match | No |" in md
    assert "| Ceremony verified | Yes |" in md
    assert "0xaa" in md and "0xbb" in md
    assert "Degraded run" not in md
    assert "deployed verifier predates" in md


# ── #2413 / #2465 / #2466 / #2467 / #2468 — p4 renderers that dropped data ──


class TestReviewWorkspaceDroppedFields:
    """`_render_review_workspace` rendered 4 of `ReviewWorkspace`'s 8 content
    fields and 5 of `CoverageGapAgg`'s 6 keys, so a fully populated workspace —
    fuzz scaffolds, the attack checklist, off-chain actors and the entire
    embedded cross-contract accounting report — rendered as a title plus an
    empty Coverage Gaps heading. (#2413)"""

    _WS = {
        "coverageGaps": {"untestedRiskClusters": ["oracle"],
                         "synthesisBlindSpots": ["settlement-accounting"]},
        "fuzzScaffolds": [{"contract": "Vault", "tool": "echidna",
                           "scaffoldPath": "test/VaultInvariants.sol",
                           "invariantsCovered": ["totalAssets-ge-supply"]}],
        "attackChecklist": [{"contract": "Vault", "objective": 3,
                             "objectiveLabel": "drain-collateral",
                             "relevant": True, "notes": "no deadline"},
                            {"contract": "Vault", "objective": 4,
                             "objectiveLabel": "brick-withdrawals",
                             "relevant": False, "notes": ""}],
        "offChainActors": [{"role": "keeper", "file": "bots/keeper.ts",
                            "line": 12, "pattern": "signs rebalance",
                            "trustAssumption": "keeper is honest"}],
        "crossContractAccounting": {
            "flows": [{"chain": ["Vault", "Strategy"], "feePoints": ["perfFee"],
                       "roundingSites": ["convertToShares"],
                       "conservationStatus": "suspicious", "risk": "high",
                       "note": "fee taken twice"}],
            "invariantLinks": [{"contractA": "Vault", "variableA": "totalAssets",
                                "contractB": "Strategy", "variableB": "deployed",
                                "relationship": "must-equal", "verified": False}],
            "callbackHazards": [{"contract": "Vault",
                                 "callbackPoint": "onFlashLoan",
                                 "staleVariable": "totalAssets", "risk": "high"}],
            "feePropagationRisks": ["fee compounds across the hop"],
            "roundingPropagationRisks": ["dust accrues to the last redeemer"],
            "crossChainMessageRisks": ["replay on the L2 leg"],
            "totalFlowsAnalyzed": 1, "suspiciousFlows": 1,
        },
    }

    def _md(self) -> str:
        return _non_empty_md("review-workspace.json", self._WS)

    def test_synthesis_blind_spots_are_rendered(self):
        # The sixth CoverageGapAgg key was missing from the renderer's key
        # tuple, so the risk clusters no review lane ever reached — the gap
        # class an auditor most needs — rendered nowhere. (#2413)
        assert "settlement-accounting" in self._md()

    def test_fuzz_scaffolds_are_rendered(self):
        md = self._md()
        assert "Fuzz Scaffolds" in md
        assert "test/VaultInvariants.sol" in md

    def test_attack_checklist_is_rendered_with_relevant_count(self):
        md = self._md()
        # 1 of 2 cells is relevant; the count is what turns into review work.
        assert "Attack Checklist (1/2 relevant)" in md
        assert "drain-collateral" in md

    def test_off_chain_actors_are_rendered(self):
        md = self._md()
        assert "Off-Chain Actors" in md
        assert "keeper is honest" in md

    def test_cross_contract_accounting_report_is_rendered(self):
        # An entire embedded report (flows / invariantLinks / callbackHazards /
        # the three propagation-risk lists) had no rendered representation at
        # all. (#2413)
        md = self._md()
        assert "Cross-Contract Accounting" in md
        assert "Vault to Strategy" in md
        assert "fee taken twice" in md
        assert "onFlashLoan" in md
        assert "fee compounds across the hop" in md
        assert "dust accrues to the last redeemer" in md
        assert "replay on the L2 leg" in md

    def test_unverified_invariant_link_does_not_read_as_verified(self):
        # A cross-contract link nothing proved is a live assumption; it must
        # render "No", never an empty cell that reads as checked. (#2413)
        md = self._md()
        row = next(ln for ln in md.splitlines() if "must-equal" in ln)
        assert row.rstrip().endswith("| No |")

    def test_empty_coverage_gaps_say_none_not_a_bare_heading(self):
        # An all-empty aggregate used to emit "## Coverage Gaps" followed by
        # nothing, which reads as a truncated document rather than "no gaps".
        md = _non_empty_md("review-workspace.json",
                           {"coverageGaps": {"untestedRiskClusters": []}})
        assert "## Coverage Gaps" in md
        assert "_None._" in md


class TestReviewPrepSynthesisLeads:
    def test_synthesis_leads_are_rendered_priority_first(self):
        # `_render_review_prep` rendered 5 of ReviewPrep's 6 content fields and
        # dropped `synthesisLeads`, so the risk-ordered entry-point review work
        # queue produced by the 4A.6 synthesis bridge never reached the human
        # reader of review-prep.md — only the proposal builder consumed it.
        # (#2465)
        md = _non_empty_md("review-prep.json", {"synthesisLeads": [
            {"entryPoint": "Vault.deposit", "finalPriority": 2,
             "riskCluster": "accounting"},
            {"entryPoint": "Vault.withdraw", "finalPriority": 9,
             "riskCluster": "accounting", "forkChanged": True,
             "boostReasons": ["fork-modified", "untraced transfer"]},
        ]})
        assert "Synthesis Leads (2)" in md
        assert "Vault.withdraw" in md
        assert "fork-modified" in md
        # The queue is worked top-down, so the highest priority must sort first.
        assert md.index("Vault.withdraw") < md.index("Vault.deposit")

    def test_non_numeric_priority_does_not_break_the_queue(self):
        # Ordering the queue must never be able to kill the whole page. (#2465)
        md = _non_empty_md("review-prep.json", {"synthesisLeads": [
            {"entryPoint": "A.f", "finalPriority": None},
            {"entryPoint": "B.g", "finalPriority": "high"},
            {"entryPoint": "C.h", "finalPriority": 5},
        ]})
        assert md.index("C.h") < md.index("A.f")


class TestBusinessLogicReviewerPrompts:
    def test_reviewer_prompts_are_rendered(self):
        # `_render_business_logic_review` emitted only the table, omitting the
        # "Reviewer prompts" section both sibling lane renderers emit — so the
        # code side of every spec drift and the missing-layer list of every
        # unenforced flow never reached business-logic-review.md. (#2467)
        md = _non_empty_md("business-logic-review.json", {"items": [
            {"id": "BL001", "severity": "high", "status": "drift",
             "category": "spec-drift", "spec": "vesting is linear",
             "reviewerPrompt": "docs say linear but Vesting.sol:44 implements a cliff"},
        ]})
        assert "## Reviewer prompts" in md
        assert "implements a cliff" in md

    def test_null_spec_and_enforced_at_do_not_crash(self):
        # `i["spec"][:60]` and `i["enforcedAt"][:3]` assumed non-null. (#2467)
        md = _non_empty_md("business-logic-review.json", {"items": [
            {"id": "BL002", "spec": None, "enforcedAt": None},
        ]})
        assert "BL002" in md


@pytest.mark.parametrize("name,key", [
    # `d.get(k, [])` only covers an ABSENT key. `validate._compatible` declares
    # an explicit JSON null to be a legal "field left unset" placeholder, so
    # these artefacts validated green and then killed their renderer with
    # `len(None)` / `"x" in None` — a crash in place of a degraded page. (#2466)
    ("async-composition.json", "items"),
    ("lifecycle-review.json", "items"),
    ("business-logic-review.json", "items"),
    ("validated-findings.json", "findings"),
    ("validated-findings.json", "discarded"),
    ("severity-prep.json", "findings"),
    ("triaged-findings.json", "findings"),
    ("provenance.json", "notes"),
])
def test_null_list_field_degrades_instead_of_raising(name: str, key: str):
    md = render(name, {key: None})
    assert isinstance(md, str)
    assert md.lstrip().startswith("#")


class TestAllRenderersWithNullFields:
    """A repo-wide sweep of the `{key: None}` shape across every renderer, so a
    newly added renderer cannot reintroduce the `d.get(k, [])` crash. (#2466)"""

    _NULL_KEYS = ("items", "findings", "discarded", "notes", "entrypoints",
                  "coverageGaps", "synthesisLeads", "crossContractAccounting",
                  "attackChecklist", "fuzzScaffolds", "offChainActors")

    @pytest.mark.parametrize("name", sorted(_RENDERERS.keys()))
    def test_renders_without_error(self, name: str):
        for key in self._NULL_KEYS:
            md = render(name, {key: None})
            assert isinstance(md, str)
            assert md.lstrip().startswith("#"), f"{name} with {key}=None"


class TestVmSemanticDiffHarnesses:
    def test_harness_table_has_no_empty_cells(self):
        # `_render_vm_semantic_diff` read `title`/`category` off each harness,
        # but `SuggestedHarness` carries mismatchId/description/testStrategy —
        # so every row of the "Suggested Harnesses" table rendered as
        # `| HARNESS-… |  |  |` and the auditor never saw what to test. (#2535)
        from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
            build_vm_semantic_diff_from_names,
        )

        report = build_vm_semantic_diff_from_names("evm", "solana")
        data = report.to_dict()
        assert data["suggestedHarnesses"], "fixture produced no harnesses"

        md = _non_empty_md("vm-semantic-diff.json", data)
        start = md.index("## Suggested Harnesses")
        rows = [ln for ln in md[start:].splitlines() if ln.startswith("| HARNESS-")]
        assert len(rows) == len(data["suggestedHarnesses"])
        for row in rows:
            cells = [c.strip() for c in row.strip().strip("|").split("|")]
            assert all(cells), f"empty cell in harness row: {row!r}"

    def test_harness_null_fields_render_blank_not_none(self):
        # An explicit JSON null validates green, and `.get(k, "")` only covers
        # an ABSENT key — the cell would otherwise read the literal "None". (#2535)
        md = _non_empty_md("vm-semantic-diff.json", {"suggestedHarnesses": [
            {"id": "HARNESS-X-0", "mismatchId": None, "description": None,
             "testStrategy": None},
        ]})
        row = next(ln for ln in md.splitlines() if ln.startswith("| HARNESS-X-0"))
        assert "None" not in row


class TestVmSemanticDiffRiskSummary:
    def test_risk_summary_reaches_the_markdown(self):
        # The rendered .md carried the heading and the two chain names and
        # nothing else, so a run whose diff reached no verdict rendered
        # identically to one that did. (#3697)
        from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
            build_vm_semantic_diff_from_names,
        )

        report = build_vm_semantic_diff_from_names("ethereum", "arbitrum")
        md = _non_empty_md("vm-semantic-diff.json", report.to_dict())
        assert "## Risk Summary" in md
        assert "unknown:" in md


# ── #3290: an extensionless artefact name is a caller bug, not absence ──────


class TestRenderRejectsAStem:
    """``render()`` returning "" for an unregistered name is load-bearing (#3078):
    the CLI ``_emit`` and the MCP writer read it as "JSON only, no renderer". But
    that silence also turned a *mistyped* key into an empty file written over a
    good one — ``render("report", d)`` returned "" and truncated an 88 KB report.
    All 89 registered keys end in ``.json``, so a stem can never match."""

    def test_stem_raises_with_the_intended_name(self):
        import pytest

        from audit_core import render as render_mod

        with pytest.raises(ValueError, match=r"report\.json"):
            render_mod.render("report", {})

    def test_unregistered_but_well_formed_name_still_returns_empty(self):
        from audit_core import render as render_mod

        assert render_mod.render("no-such-artefact.json", {}) == ""

    def test_every_registered_key_has_an_extension(self):
        from audit_core import render as render_mod

        assert [k for k in render_mod._RENDERERS if "." not in k] == []


# ── #3770: a scalar row must not take the producer down ────────────────────


class TestScalarRowsRenderInsteadOfRaising:
    """`provenProperties: ["StakeLedger.ledgerSolvency", ...]` is the shape a
    Certora rule list has before `_to_proven` wraps it, and it is what a
    hand-bridged p5 artefact keeps. Calling `.get` on every entry raised
    ``AttributeError: 'str' object has no attribute 'get'`` INSIDE the renderer,
    which aborted `mutation_test`, `gas_dos_test` and `fork_test` over MCP after
    each had already written its artefact — while the identical CLI subcommand
    exited 0, because the CLI renders markdown only under ``--markdown``.
    """

    def _md(self, data):
        from audit_core.render import render
        return render("test-results.json", data)

    def test_a_bare_property_name_renders_as_the_property(self):
        md = self._md({
            "testRuns": [], "violations": [],
            "provenProperties": ["StakeLedger.ledgerSolvency"],
        })
        assert "StakeLedger.ledgerSolvency" in md, (
            "the name is the only thing the row carries; dropping it would "
            "trade a crash for a silently empty table"
        )

    def test_scalar_rows_in_every_list_of_the_artefact(self):
        md = self._md({
            "testRuns": ["forge"],
            "violations": ["EntryPoint.depositNeverWraps"],
            "provenProperties": [None],
        })
        assert "forge" in md
        assert "EntryPoint.depositNeverWraps" in md

    def test_a_record_row_is_unchanged(self):
        md = self._md({
            "testRuns": [{"method": "unit", "tool": "forge", "target": "T",
                          "result": "pass", "duration": "1s"}],
            "violations": [{"property": "P", "method": "unit", "tool": "forge",
                            "severity": "high", "counterexample": "x"}],
            "provenProperties": [{"property": "Q", "tool": "certora",
                                  "scope": "S"}],
        })
        for expected in ("unit", "forge", "P", "high", "Q", "certora", "S"):
            assert expected in md

