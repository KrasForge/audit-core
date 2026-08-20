"""Focused regression tests for Phase 0.9 intake / documentation-readiness.

Covers issue #1755: the ``tests/*.ts|js`` runnable-tests blind spot, crashes on
null/mistyped scope & terms, the ``docs/*.md`` spec false-positive, tag/sha256
locked-commit false-negatives, and untrusted-repo containment/DoS hardening.

The happy-path / integration coverage lives in ``tests/test_phase0_expansion.py``.
"""

from __future__ import annotations

import os
from pathlib import Path

from audit_core.models import DocumentationReadiness
from audit_core.phases.p0_scoping.intake_readiness import (
    _has_diagram,
    _has_runnable_tests,
    _has_spec,
    _has_threat_model,
    _locked_commit,
    _natspec_coverage,
    _read_text_safe,
    _safe_repo_path,
    _walk_suffix,
    build_questionnaire,
    compute_readiness,
    run_intake,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── Medium: tests/*.ts|js runnable-tests blind spot ─────────────────────────


def test_has_runnable_tests_hardhat_ts_in_plural_tests_dir(tmp_path: Path) -> None:
    # #1755: a Hardhat/TS suite under the plural ``tests/`` dir with ``*.ts``
    # was only ever checked for ``*.sol`` → spurious blocking FAIL.
    _write(tmp_path / "hardhat.config.ts", "export default {};")
    _write(tmp_path / "tests" / "Vault.test.ts", "describe('v', () => {});")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_hardhat_js_in_plural_tests_dir(tmp_path: Path) -> None:
    _write(tmp_path / "hardhat.config.js", "module.exports = {};")
    _write(tmp_path / "tests" / "vault.test.js", "describe('v', () => {});")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_foundry_sol_in_singular_test_dir(tmp_path: Path) -> None:
    # The pre-existing Foundry layout must keep working.
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "test" / "A.t.sol", "contract T {}")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_config_without_tests_is_false(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    assert _has_runnable_tests(tmp_path) is False


# ── Medium: crash on null / mistyped scope & terms ──────────────────────────


def test_locked_commit_null_commit_does_not_crash() -> None:
    # #1755: commit=null is the natural encoding of "not locked yet" — the very
    # case this gate flags — and must return False, not raise AttributeError.
    assert _locked_commit({"target": {"commit": None}}) is False


def test_locked_commit_null_target_does_not_crash() -> None:
    assert _locked_commit({"target": None}) is False


def test_locked_commit_non_dict_scope_does_not_crash() -> None:
    assert _locked_commit([]) is False
    assert _locked_commit(None) is False  # type: ignore[arg-type]


def test_build_questionnaire_null_and_mistyped_values() -> None:
    # #1755: null trustLevel (None.lower()), bare-string chains (str.get), a
    # null target, and non-list collections must all degrade, not crash.
    scope = {
        "target": None,
        "inScope": None,
        "chains": ["ethereum", {"name": "base"}],
        "actors": [{"name": "admin", "trustLevel": None},
                   {"name": "op", "trustLevel": "trusted"}],
        "previousAudits": [None, {"url": "u"}],
        "dependencies": "not-a-list",
        "engagement": None,
    }
    q = build_questionnaire(scope)
    assert q["commit"] == ""
    assert q["inScope"] == []
    assert q["deploymentTargets"] == ["base"]  # bare-string chain dropped
    assert q["trustedActors"] == ["op"]        # null trustLevel dropped
    assert q["previousAudits"] == ["u"]
    assert q["externalIntegrations"] == []
    assert q["client"] == ""


def test_build_questionnaire_non_dict_scope() -> None:
    assert build_questionnaire([]) is not None  # type: ignore[arg-type]
    assert build_questionnaire(None)["commit"] == ""  # type: ignore[arg-type]


def test_compute_readiness_null_scope_and_mistyped_terms(tmp_path: Path) -> None:
    # scope=null and a truthy non-dict terms ("yes") must not raise.
    dr = compute_readiness(tmp_path, None, terms="yes")  # type: ignore[arg-type]
    assert isinstance(dr, DocumentationReadiness)
    assert dr.gate == "fail"  # nothing signed / locked → blocks


def test_run_intake_survives_malformed_scope(tmp_path: Path) -> None:
    intake = run_intake(tmp_path, {"target": None, "actors": [{"trustLevel": None}]})
    assert intake.documentationReadiness.gate == "fail"


# ── Low: locked-commit tag / sha256 false-negatives ─────────────────────────


def test_locked_commit_tag_in_commit_field() -> None:
    # #1755: a version tag placed in the commit field pins an exact revision.
    assert _locked_commit({"target": {"commit": "v2.0.0"}}) is True


def test_locked_commit_non_v_tag() -> None:
    assert _locked_commit({"target": {"commit": "release-1.0"}}) is True


def test_locked_commit_sha256() -> None:
    # #1755: git's sha256 object format is 64 hex — the old {7,40} cap missed it.
    assert _locked_commit({"target": {"commit": "a" * 64}}) is True


def test_locked_commit_short_and_full_sha1() -> None:
    assert _locked_commit({"target": {"commit": "abc1234"}}) is True
    assert _locked_commit({"target": {"commit": "b" * 40}}) is True


def test_locked_commit_moving_refs_still_false() -> None:
    for ref in ("latest", "main", "master", "HEAD", "", "develop"):
        assert _locked_commit({"target": {"commit": ref}}) is False


def test_locked_commit_tag_in_branch_field() -> None:
    assert _locked_commit(
        {"target": {"commit": "develop", "branch": "v1.2.3"}}) is True


# ── Low: docs/*.md spec false-positive ──────────────────────────────────────


def test_has_spec_ignores_generic_docs(tmp_path: Path) -> None:
    # #1755: a repo whose only docs are CONTRIBUTING.md/CHANGELOG.md must NOT
    # satisfy the spec check.
    _write(tmp_path / "docs" / "CONTRIBUTING.md", "# How to contribute")
    _write(tmp_path / "docs" / "CHANGELOG.md", "# Changes")
    assert _has_spec(tmp_path) is False


def test_has_spec_accepts_spec_like_docs(tmp_path: Path) -> None:
    _write(tmp_path / "docs" / "design.md", "# Design")
    assert _has_spec(tmp_path) is True


def test_has_spec_accepts_named_spec_file(tmp_path: Path) -> None:
    _write(tmp_path / "docs" / "spec.md", "# Spec")
    assert _has_spec(tmp_path) is True


# ── Low: untrusted-repo containment / DoS hardening ─────────────────────────


def test_safe_repo_path_rejects_escape(tmp_path: Path) -> None:
    assert _safe_repo_path(tmp_path, "../evil.sol") is None
    assert _safe_repo_path(tmp_path, "/etc/passwd") is None
    assert _safe_repo_path(tmp_path, "a/../../b.sol") is None
    assert _safe_repo_path(tmp_path, None) is None
    assert _safe_repo_path(tmp_path, "src/A.sol") == tmp_path / "src" / "A.sol"


def test_natspec_coverage_ignores_out_of_repo_inscope(tmp_path: Path) -> None:
    # #1755: an in-scope entry that escapes the repo must not be scanned — the
    # documented out-of-tree file must not inflate coverage.
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(tmp_path / "outside.sol", "/// @notice documented\ncontract O {}")
    assert _natspec_coverage(repo, {"inScope": ["../outside.sol"]}) == ""


def test_read_text_safe_skips_symlink_and_special(tmp_path: Path) -> None:
    # A symlink (attack vector for FIFO/device targets) is never opened.
    target = tmp_path / "real.md"
    target.write_text("hello")
    link = tmp_path / "link.md"
    link.symlink_to(target)
    assert _read_text_safe(link) == ""
    assert _read_text_safe(target) == "hello"
    assert _read_text_safe(tmp_path / "missing.md") == ""
    # A FIFO named like a doc must not hang the read.
    fifo = tmp_path / "pipe.md"
    os.mkfifo(fifo)
    assert _read_text_safe(fifo) == ""


def test_walk_suffix_does_not_follow_symlinked_dir(tmp_path: Path) -> None:
    # A symlinked-directory cycle must not loop; the target is walked once.
    (tmp_path / "real").mkdir()
    _write(tmp_path / "real" / "a.md", "x")
    (tmp_path / "loop").symlink_to(tmp_path)  # cycle back to root
    found = list(_walk_suffix(tmp_path, ".md"))
    assert [p.name for p in found] == ["a.md"]


# ── Low: run_intake output_dir signature parity (writes nothing) ────────────


def test_run_intake_does_not_write_artifact(tmp_path: Path) -> None:
    # The caller persists intake.json; run_intake only computes the model.
    out = tmp_path / "out"
    out.mkdir()
    run_intake(tmp_path, {"inScope": ["src/A.sol"]}, output_dir=out)
    assert list(out.iterdir()) == []


# ── regression: locked-via-branch when commit empty/moving (phase-0 review) ──


def test_locked_commit_tag_in_branch_when_commit_empty() -> None:
    # The commit field is often left empty while the branch pins a release tag.
    assert _locked_commit({"target": {"commit": "", "branch": "v1.2.3"}}) is True


def test_locked_commit_tag_in_branch_when_commit_is_moving_ref() -> None:
    assert _locked_commit({"target": {"commit": "main", "branch": "v1.2.3"}}) is True


def test_locked_commit_moving_branch_still_false() -> None:
    assert _locked_commit({"target": {"commit": "", "branch": "main"}}) is False


def test_has_spec_accepts_top_level_named_doc(tmp_path: Path) -> None:
    # A root-level Architecture.md reads like a spec — the case-sensitive globs
    # only caught spec*/SPEC*/whitepaper*, so apply the semantic name match here.
    _write(tmp_path / "Architecture.md", "# Architecture")
    assert _has_spec(tmp_path) is True


def test_has_spec_ignores_top_level_readme(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Readme")
    _write(tmp_path / "CHANGELOG.md", "# Changes")
    assert _has_spec(tmp_path) is False


# ── vendored dependency trees must not answer for the audited protocol ───────


def test_has_spec_ignores_vendored_node_modules(tmp_path: Path) -> None:
    # A repo whose only spec-shaped path is node_modules/jasmine/spec/x.js
    # satisfied the (blocking, for a large in-scope list) spec gate, so intake
    # reported "spec/whitepaper ✓" for a protocol that ships no spec. (#2632)
    _write(tmp_path / "node_modules" / "jasmine" / "spec" / "x.js", "// dep")
    _write(tmp_path / "README.md", "# Readme")
    assert _has_spec(tmp_path) is False


def test_has_threat_model_ignores_vendored_dependency_doc(tmp_path: Path) -> None:
    # lib/openzeppelin-contracts/SECURITY.md mentioning "threat model" made the
    # threat-model item pass, suppressing the class-36 row 36.3 finding that
    # process_defect_scan.readiness_findings emits from it. (#2632)
    _write(tmp_path / "lib" / "openzeppelin-contracts" / "SECURITY.md",
           "Our threat model is documented upstream.")
    assert _has_threat_model(tmp_path) is False


def test_has_threat_model_still_sees_first_party_doc(tmp_path: Path) -> None:
    # The audited tree's own threat model must keep counting. (#2632)
    _write(tmp_path / "docs" / "threat-model.md", "# Threat Model\nSTRIDE")
    assert _has_threat_model(tmp_path) is True


def test_has_threat_model_ignores_an_npm_scope_vendored_doc(tmp_path: Path) -> None:
    # Same substitution as #2632, one directory convention further out: an
    # explorer-sourced or Hardhat target vendors OpenZeppelin under
    # `@openzeppelin/` rather than `lib/`, and its SECURITY.md answered the gate
    # for the audited protocol. (#3697)
    _write(tmp_path / "@openzeppelin" / "contracts" / "SECURITY.md",
           "Our threat model is documented upstream.")
    assert _has_threat_model(tmp_path) is False


def test_has_diagram_ignores_vendored_images(tmp_path: Path) -> None:
    # A dependency's badge SVG is not the target's architecture diagram. (#2632)
    _write(tmp_path / "node_modules" / "dep" / "docs" / "flow.svg", "<svg/>")
    assert _has_diagram(tmp_path) is False


# ── runnable tests in monorepo / sub-crate layouts ──────────────────────────


def test_has_runnable_tests_soroban_subcrate_layout(tmp_path: Path) -> None:
    # The standard Soroban multi-contract layout has no root Cargo.toml, so the
    # root-only manifest probe failed the BLOCKING runnable-tests gate on a
    # target where `cargo test` runs — spuriously blocking the engagement while
    # scope_recon classified it as soroban. (#2850)
    _write(tmp_path / "contracts" / "token" / "Cargo.toml",
           "[dependencies]\nsoroban-sdk = \"21\"\n")
    _write(tmp_path / "contracts" / "token" / "src" / "lib.rs",
           "pub fn f() {}\n#[cfg(test)]\nmod t { #[test] fn a() {} }")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_soroban_subcrate_integration_dir(tmp_path: Path) -> None:
    # Same layout with a crate-local tests/ dir instead of an inline module.
    # (#2850)
    _write(tmp_path / "contracts" / "token" / "Cargo.toml", "[package]\n")
    _write(tmp_path / "contracts" / "token" / "tests" / "it.rs", "#[test]\nfn a() {}")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_evm_monorepo_package(tmp_path: Path) -> None:
    # The same root-only assumption failed a monorepo whose Foundry package
    # lives in contracts/. (#2850)
    _write(tmp_path / "contracts" / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "contracts" / "test" / "A.t.sol", "contract T {}")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_vendored_suite_does_not_count(tmp_path: Path) -> None:
    # A dependency's own test suite is not a runnable env for the target. (#2850)
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "lib" / "forge-std" / "test" / "Std.t.sol", "contract T {}")
    assert _has_runnable_tests(tmp_path) is False


# ── locked-commit: moving branch names are not pinned revisions ─────────────


def test_locked_commit_moving_branch_names_are_not_tags() -> None:
    # _TAG_RE was applied with .search(), so any ref ending in a number counted
    # as a pinned tag: "audit-2024" (the common "audit the audit-2024 branch"
    # form) passed the blocking locked-commit item — precisely the case the gate
    # exists to catch. (#2856)
    for branch in ("audit-2024", "feature/issue-123", "sprint-3", "release/v2",
                   "hotfix-1", "chore/bump-openzeppelin-5", "2024-q1-branch"):
        assert _locked_commit(
            {"target": {"commit": "", "branch": branch}}) is False, branch


def test_locked_commit_moving_ref_in_commit_field_is_not_a_tag() -> None:
    # The same .search() laxity applied to the commit field. (#2856)
    assert _locked_commit({"target": {"commit": "feature/issue-123"}}) is False
    assert _locked_commit({"target": {"commit": "sprint-3"}}) is False


def test_locked_commit_release_tags_still_count() -> None:
    # Real release tags must keep pinning the revision. (#2856)
    for ref in ("v2.0.0", "1.2.3", "release-1.0", "audit/v1.2", "v1.2.3-rc1"):
        assert _locked_commit({"target": {"commit": ref}}) is True, ref
        assert _locked_commit(
            {"target": {"commit": "", "branch": ref}}) is True, ref


# ── spec discovery beyond case-sensitive markdown ───────────────────────────


def test_has_spec_finds_capitalised_pdf_whitepaper(tmp_path: Path) -> None:
    # docs/Whitepaper.pdf was invisible: the globs were case-sensitive and the
    # name match was markdown-only, so the blocking spec gate failed and intake
    # stamped "do not start the clock" on a target that has a whitepaper.
    # (#2859)
    _write(tmp_path / "docs" / "Whitepaper.pdf", "%PDF-1.4")
    assert _has_spec(tmp_path) is True


def test_has_spec_finds_non_markdown_doc_formats(tmp_path: Path) -> None:
    # Sphinx (.rst) and capitalised PDFs are specs too. (#2859)
    for name in ("Specification.pdf", "Design.rst", "Protocol.adoc"):
        repo = tmp_path / name.replace(".", "_")
        _write(repo / "docs" / name, "spec body")
        assert _has_spec(repo) is True, name


def test_has_spec_still_ignores_non_spec_doc_names(tmp_path: Path) -> None:
    # Widening the extension set must not widen what counts as a spec. (#2859)
    _write(tmp_path / "docs" / "CONTRIBUTING.rst", "how to contribute")
    _write(tmp_path / "docs" / "changelog.pdf", "%PDF-1.4")
    assert _has_spec(tmp_path) is False


# ── architecture diagram vs branding ───────────────────────────────────────


def test_has_diagram_ignores_logo(tmp_path: Path) -> None:
    # Any .png/.svg anywhere counted as an architecture diagram, so a repo whose
    # only image is assets/logo.png passed the 'architecture diagram' item and
    # never got the class-36 row 36.2 finding. (#2862)
    _write(tmp_path / "assets" / "logo.png", "PNG")
    _write(tmp_path / "assets" / "badge.svg", "<svg/>")
    assert _has_diagram(tmp_path) is False


def test_has_diagram_accepts_diagram_named_and_docs_images(tmp_path: Path) -> None:
    # A diagram-shaped name anywhere, an image inside the docs tree, and a
    # diagram-editor source all still count. (#2862)
    for rel in ("assets/architecture.png", "docs/components.svg",
                "design/system.drawio"):
        repo = tmp_path / rel.replace("/", "_").replace(".", "_")
        _write(repo / rel, "x")
        assert _has_diagram(repo) is True, rel


def test_readiness_item_architecture_diagram_fails_on_logo_only(
        tmp_path: Path) -> None:
    # Gate-level: the item must report absent so the 36.2 process-defect finding
    # is emitted for a target with zero architecture documentation. (#2862)
    _write(tmp_path / "assets" / "logo.png", "PNG")
    dr = compute_readiness(tmp_path, {"inScope": []}, terms=None)
    item = next(i for i in dr.items if i.item == "architecture diagram")
    assert item.passed is False


# ── complexity escalation is a threshold, not a framework exemption ─────────


def test_large_soroban_engagement_still_needs_a_spec(tmp_path: Path) -> None:
    # ``fp != "soroban"`` exempted every Soroban target from the spec
    # requirement, so a 40-crate Soroban engagement with no spec passed the gate
    # while the identical Foundry engagement failed it. (#2975)
    scope = {"target": {"framework": "soroban", "commit": "a" * 40},
             "inScope": [f"contracts/c{i}/src/lib.rs" for i in range(41)]}
    _write(tmp_path / "Cargo.toml", "[package]\n")
    _write(tmp_path / "src" / "lib.rs", "#[cfg(test)]\nmod t { #[test] fn a() {} }")
    dr = compute_readiness(tmp_path, scope,
                           {"signedBeforeTechnicalWork": True, "roeGate": "pass"})
    assert "spec/whitepaper" in " ".join(dr.blockingGaps)
    assert dr.gate == "fail"


def test_moderate_soroban_engagement_spec_is_not_blocking(tmp_path: Path) -> None:
    # Rust in-scope lists are file-count-inflated relative to Solidity, so the
    # Soroban escalation point sits at 40 rather than 15 — a 20-crate target
    # keeps the non-blocking treatment the old carve-out gave it. (#2975)
    scope = {"target": {"framework": "soroban"},
             "inScope": [f"contracts/c{i}/src/lib.rs" for i in range(20)]}
    dr = compute_readiness(tmp_path, scope, terms=None)
    item = next(i for i in dr.items if i.item == "spec/whitepaper")
    assert item.blocking is False


def test_evm_spec_threshold_unchanged(tmp_path: Path) -> None:
    # The EVM escalation point stays at >15 in-scope files. (#2975)
    scope = {"target": {"framework": "foundry"},
             "inScope": [f"src/C{i}.sol" for i in range(16)]}
    dr = compute_readiness(tmp_path, scope, terms=None)
    item = next(i for i in dr.items if i.item == "spec/whitepaper")
    assert item.blocking is True


# ── the Phase-0.8 RoE gate is part of "may we start?" ───────────────────────


def _ready_repo(tmp_path: Path) -> Path:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "test" / "A.t.sol", "contract T {}")
    return tmp_path


def test_readiness_gate_blocks_when_roe_gate_failed(tmp_path: Path) -> None:
    # Intake read only signedBeforeTechnicalWork, so an engagement whose Phase
    # 0.8 RoE gate FAILED (no NDA, no disclosure policy, mainnet writes with no
    # safe harbor) still passed intake — the two artefacts contradicted each
    # other and nothing cross-checked them. (#2978)
    repo = _ready_repo(tmp_path)
    terms = {"signedBeforeTechnicalWork": True, "roeGate": "fail",
             "blockingGaps": ["NDA not signed", "disclosure policy not captured",
                              "no named security contact for escalation",
                              "mainnet writes permitted but no safe harbor"]}
    dr = compute_readiness(repo, {"target": {"commit": "a" * 40}}, terms)
    assert dr.gate == "fail"
    gaps = " ".join(dr.blockingGaps)
    assert "RoE gate" in gaps
    assert "NDA not signed" in gaps  # the 0.8 gaps travel with the intake gate


def test_readiness_gate_passes_when_roe_gate_passed(tmp_path: Path) -> None:
    # A passing 0.8 gate must not block the engagement. (#2978)
    repo = _ready_repo(tmp_path)
    terms = {"signedBeforeTechnicalWork": True, "roeGate": "pass"}
    dr = compute_readiness(repo, {"target": {"commit": "a" * 40}}, terms)
    assert dr.gate == "pass"
    item = next(i for i in dr.items if i.item == "RoE gate")
    assert (item.passed, item.blocking) == (True, True)


def test_unrecorded_roe_gate_reads_as_unknown_not_clean(tmp_path: Path) -> None:
    # No roeGate recorded means the verdict could not be established: report it
    # unpassed (empty ≠ clean) but not blocking — a missing 0.8 artefact must
    # not fabricate a blocker either. (#2978)
    repo = _ready_repo(tmp_path)
    dr = compute_readiness(repo, {"target": {"commit": "a" * 40}},
                           {"signedBeforeTechnicalWork": True})
    item = next(i for i in dr.items if i.item == "RoE gate")
    assert (item.passed, item.blocking) == (False, False)
    assert "not recorded" in item.detail
    assert dr.gate == "pass"
