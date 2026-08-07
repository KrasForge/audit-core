"""Tests for Phase 1.6 — Documentation & Ecosystem Recon."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import (
    GitHistory,
    PreviousAudit,
    Recon,
    RelatedExploit,
    SpecDriftSources,
)
from audit_core.phases.p1_fingerprinting.doc_recon import (
    _collect_docs,
    _detect_spec_drift_sources,
    _git_contributor_count,
    _git_recent_changes,
    _scan_todo_fixme_hack,
    _scan_todo_fixme_hack_rs,
    run_doc_recon,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_recon_defaults() -> None:
    r = Recon()
    assert r.previousAudits == []
    assert r.relatedExploits == []
    assert r.activeBountyProgram is False
    assert r.notes == ""


def test_recon_to_dict() -> None:
    r = Recon(notes="test")
    d = r.to_dict()
    assert d["notes"] == "test"
    assert isinstance(d["previousAudits"], list)
    assert isinstance(d["specDriftSources"], dict)
    assert isinstance(d["gitHistory"], dict)


def test_previous_audit_model() -> None:
    pa = PreviousAudit(auditor="Spearbit", date="2024-01-15")
    assert pa.auditor == "Spearbit"
    assert pa.keyFindings == []
    assert pa.outOfScopeThenNowInScope == []


def test_related_exploit_model() -> None:
    re_ = RelatedExploit(protocol="EulerV1", category="reentrancy")
    assert re_.protocol == "EulerV1"
    assert re_.relevance == ""


def test_spec_drift_sources_model() -> None:
    sds = SpecDriftSources(readme="README.md", mismatches=["math"])
    assert sds.readme == "README.md"
    assert sds.mismatches == ["math"]


def test_git_history_model() -> None:
    gh = GitHistory(contributorCount=5, todoFixmeHack=["TODO: fix this"])
    assert gh.contributorCount == 5
    assert len(gh.todoFixmeHack) == 1


def test_recon_full_roundtrip() -> None:
    r = Recon(
        previousAudits=[PreviousAudit(auditor="Trail of Bits")],
        relatedExploits=[RelatedExploit(protocol="Compound")],
        specDriftSources=SpecDriftSources(readme="README.md"),
        gitHistory=GitHistory(contributorCount=3),
        activeBountyProgram=True,
        notes="hello",
    )
    d = r.to_dict()
    assert d["activeBountyProgram"] is True
    assert d["previousAudits"][0]["auditor"] == "Trail of Bits"
    assert d["relatedExploits"][0]["protocol"] == "Compound"
    assert d["specDriftSources"]["readme"] == "README.md"
    assert d["gitHistory"]["contributorCount"] == 3
    assert d["notes"] == "hello"


# ── spec-drift detection ──────────────────────────────────────────────────


def test_detect_readme(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Hello")
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.readme == "README.md"


def test_detect_readme_rst(tmp_path: Path) -> None:
    _write(tmp_path / "README.rst", "Hello")
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.readme == "README.rst"


def test_detect_no_readme(tmp_path: Path) -> None:
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.readme == ""


def test_detect_whitepaper(tmp_path: Path) -> None:
    _write(tmp_path / "docs" / "whitepaper.md", "# Whitepaper")
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.whitepaper == "docs/whitepaper.md"


def test_detect_spec_md(tmp_path: Path) -> None:
    _write(tmp_path / "spec.md", "# Specification")
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.whitepaper == "spec.md"


def test_detect_frontend_dir(tmp_path: Path) -> None:
    (tmp_path / "frontend").mkdir()
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.frontend == "frontend"


def test_detect_app_dir(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.frontend == "app"


def test_detect_test_dir(tmp_path: Path) -> None:
    (tmp_path / "test").mkdir()
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.testAssumptions == "test"


def test_detect_deploy_dir(tmp_path: Path) -> None:
    (tmp_path / "deploy").mkdir()
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.deployedConfig == "deploy"


def test_detect_scripts_dir(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.deployedConfig == "scripts"


def test_detect_all_sources(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "hi")
    _write(tmp_path / "docs" / "whitepaper.md", "wp")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "test").mkdir()
    (tmp_path / "deploy").mkdir()
    sds = _detect_spec_drift_sources(tmp_path)
    assert sds.readme == "README.md"
    assert sds.whitepaper == "docs/whitepaper.md"
    assert sds.frontend == "frontend"
    assert sds.testAssumptions == "test"
    assert sds.deployedConfig == "deploy"


# ── TODO/FIXME/HACK scanning ──────────────────────────────────────────────


def test_scan_todos(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Vault.sol",
        "// TODO: add reentrancy guard\nfunction deposit() {}\n"
        "// FIXME: rounding\n"
    )
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 2
    assert "TODO" in hits[0]
    assert "FIXME" in hits[1]


def test_scan_hack_markers(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Token.sol",
        "// HACK: temporary\n// XXX: review\n// WORKAROUND: gas\n"
    )
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 3


def test_scan_unsafe_danger_markers(tmp_path: Path) -> None:
    # doc 1.6.4 mandates the high-signal UNSAFE|DANGER security markers.
    _write(
        tmp_path / "src" / "Risky.sol",
        "// UNSAFE: skips allowance check\n// DANGER: unchecked delegatecall\n",
    )
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 2
    assert any("UNSAFE" in h for h in hits)
    assert any("DANGER" in h for h in hits)


def test_scan_case_insensitive(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "// todo: lowercase\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 1


def test_scan_no_matches(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Clean.sol", "// normal comment\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 0


def test_scan_no_src_dir(tmp_path: Path) -> None:
    hits = _scan_todo_fixme_hack(tmp_path)
    assert hits == []


def test_scan_contracts_dir(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "V.sol", "// TODO: fix\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 1


def test_scan_src_exists_but_holds_no_sol_falls_through(tmp_path: Path) -> None:
    # Hybrid/Hardhat repo: src/ is a TS/JS tree with zero .sol files, and the
    # contracts live under contracts/. The scan must not stop at src/ merely
    # because it exists — it should fall through to the dir with the .sol.
    _write(tmp_path / "src" / "index.ts", "// TODO: not solidity\n")
    _write(tmp_path / "contracts" / "Vault.sol", "// TODO: real marker\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 1
    assert "Vault.sol" in hits[0]


def test_scan_covers_every_source_dir(tmp_path: Path) -> None:
    # Rewritten from test_scan_first_sol_dir_still_wins, which asserted the old
    # "stop at the first directory holding .sol" behaviour: a repo that splits
    # its contracts over src/ and contracts/ had half of them never scanned, so
    # the markers in the second half were silently dropped. (#3031)
    _write(tmp_path / "src" / "A.sol", "// TODO: src marker\n")
    _write(tmp_path / "contracts" / "B.sol", "// TODO: contracts marker\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 2
    assert any("A.sol" in h for h in hits)
    assert any("B.sol" in h for h in hits)


def test_scan_rs_src_exists_but_holds_no_rs_falls_through(tmp_path: Path) -> None:
    # Rust variant of the same bug: src/ exists with no .rs, contracts/ has it.
    _write(tmp_path / "src" / "readme.txt", "// TODO: not rust\n")
    _write(tmp_path / "contracts" / "lib.rs", "// TODO: real marker\n")
    hits = _scan_todo_fixme_hack_rs(tmp_path)
    assert len(hits) == 1
    assert "lib.rs" in hits[0]


def test_scan_rs_target_only_dir_does_not_block(tmp_path: Path) -> None:
    # src/ contains .rs only under a build-artefact target/ dir (which is
    # skipped) — that must not count as "yielded" and block the real source.
    _write(tmp_path / "src" / "target" / "gen.rs", "// TODO: generated\n")
    _write(tmp_path / "contracts" / "lib.rs", "// TODO: real marker\n")
    hits = _scan_todo_fixme_hack_rs(tmp_path)
    assert len(hits) == 1
    assert "lib.rs" in hits[0]


# ── git helpers (mocked) ──────────────────────────────────────────────────


def test_git_recent_changes_no_git(tmp_path: Path) -> None:
    """Without a real git repo, return empty."""
    import subprocess
    with patch("audit_core.phases.p1_fingerprinting.doc_recon.run") as m:
        m.return_value = subprocess.CompletedProcess([], 128, stdout="", stderr="")
        result = _git_recent_changes(tmp_path)
    assert result == []


def test_git_recent_changes_parsed(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p1_fingerprinting.doc_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout="abc1234 feat: add vault\ndef5678 fix: rounding\n",
            stderr="",
        )
        result = _git_recent_changes(tmp_path)
    assert len(result) == 2
    assert "vault" in result[0]


def test_git_contributor_count_zero(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p1_fingerprinting.doc_recon.run") as m:
        m.return_value = subprocess.CompletedProcess([], 128, stdout="", stderr="")
        assert _git_contributor_count(tmp_path) == 0


def test_git_contributor_count_parsed(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p1_fingerprinting.doc_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout="    50  Alice\n    30  Bob\n    10  Charlie\n",
            stderr="",
        )
        assert _git_contributor_count(tmp_path) == 3


# ── orchestrator ────────────────────────────────────────────────────────────


def test_run_doc_recon_no_git(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Hello")
    _write(tmp_path / "src" / "V.sol", "// TODO: check\n")
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert isinstance(result, Recon)
    assert result.specDriftSources.readme == "README.md"
    # No .git → no git-derived history.
    assert result.gitHistory.contributorCount == 0
    assert result.gitHistory.recentChanges == []
    # ...but the TODO/FIXME/HACK source scan still runs on a source-snapshot
    # delivery, so developer-flagged concerns are not silently missed. (#953)
    assert any("TODO" in t for t in result.gitHistory.todoFixmeHack)


def test_run_doc_recon_with_git(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Hello")
    (tmp_path / ".git").mkdir()
    _write(tmp_path / "src" / "V.sol", "// TODO: check\n")

    import subprocess
    with patch("audit_core.phases.p1_fingerprinting.doc_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc fix\n", stderr="",
        )
        with patch("audit_core.phases.p1_fingerprinting.doc_recon.which") as w:
            w.return_value = None  # no git-cliff
            result = run_doc_recon(
                tmp_path, {}, {}, output_dir=tmp_path / "out",
            )
    assert isinstance(result, Recon)
    assert result.specDriftSources.readme == "README.md"


def test_run_doc_recon_bounty_program(tmp_path: Path) -> None:
    _write(tmp_path / "SECURITY.md", "Report bugs to...")
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert result.activeBountyProgram is True


def test_run_doc_recon_no_bounty(tmp_path: Path) -> None:
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert result.activeBountyProgram is False


def test_run_doc_recon_previous_audits(tmp_path: Path) -> None:
    scope = {
        "previousAudits": [
            {"auditor": "Spearbit", "date": "2024-01"},
            {"auditor": "Code4rena", "date": "2024-06"},
        ]
    }
    result = run_doc_recon(tmp_path, scope, {}, output_dir=tmp_path / "out")
    assert len(result.previousAudits) == 2
    assert result.previousAudits[0].auditor == "Spearbit"


def test_run_doc_recon_empty_scope(tmp_path: Path) -> None:
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert result.previousAudits == []
    assert result.relatedExploits == []


def test_run_doc_recon_to_dict(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# README")
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    d = result.to_dict()
    assert isinstance(d, dict)
    assert "previousAudits" in d
    assert "specDriftSources" in d


def test_run_doc_recon_skip_tools(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    import subprocess
    with patch("audit_core.phases.p1_fingerprinting.doc_recon.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        result = run_doc_recon(
            tmp_path, {}, {},
            output_dir=tmp_path / "out",
            skip_tools=True,
        )
    assert isinstance(result, Recon)


def test_run_doc_recon_immunefi_bounty(tmp_path: Path) -> None:
    (tmp_path / ".immunefi").mkdir()
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert result.activeBountyProgram is True


def test_run_doc_recon_collects_docs(tmp_path: Path) -> None:
    # _collect_docs must actually be wired into the orchestrator: the README
    # content is concatenated, persisted to raw/, and its availability surfaced
    # into recon.notes for consumers of recon.json.
    _write(tmp_path / "README.md", "# Proj\nLinear vesting over 12 months.")
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    raw = tmp_path / "out" / "raw" / "collected-docs.txt"
    assert raw.exists()
    assert "Linear vesting" in raw.read_text()
    assert "collected-docs.txt" in result.notes


def test_run_doc_recon_no_docs_leaves_notes_empty(tmp_path: Path) -> None:
    # An empty target collects no docs and has no changelog → notes stays "".
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert result.notes == ""


def test_run_doc_recon_git_cliff_reaches_recon(tmp_path: Path) -> None:
    # _run_git_cliff's return value must not be discarded: the changelog is both
    # persisted to raw/git-cliff.txt and surfaced into recon.notes.
    (tmp_path / ".git").mkdir()
    _write(tmp_path / "src" / "V.sol", "// TODO: check\n")
    import subprocess
    with patch(f"{MOD}.run") as m, patch(f"{MOD}.which") as w:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="## v1.0.0\n- feat: add vault\n- fix: rounding\n", stderr="",
        )
        w.return_value = True  # git-cliff present
        result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert (tmp_path / "out" / "raw" / "git-cliff.txt").exists()
    assert "changelog" in result.notes



MOD = "audit_core.phases.p1_fingerprinting.doc_recon"




class TestCollectDocs:
    def test_collects_readme(self, tmp_path: Path):
        (tmp_path / "README.md").write_text("# My Project\nLinear vesting over 12 months.")
        sds = SpecDriftSources(readme="README.md")
        result = _collect_docs(tmp_path, sds)
        assert "My Project" in result
        assert "Linear vesting" in result

    def test_collects_whitepaper_md(self, tmp_path: Path):
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "whitepaper.md").write_text("# Whitepaper\nCapped supply at 1M tokens.")
        sds = SpecDriftSources(whitepaper="docs/whitepaper.md")
        result = _collect_docs(tmp_path, sds)
        assert "Capped supply" in result

    def test_skips_pdf_whitepaper(self, tmp_path: Path):
        (tmp_path / "whitepaper.pdf").write_bytes(b"PDF binary")
        sds = SpecDriftSources(whitepaper="whitepaper.pdf")
        result = _collect_docs(tmp_path, sds)
        assert result == ""

    def test_returns_empty_when_no_docs(self, tmp_path: Path):
        sds = SpecDriftSources()
        result = _collect_docs(tmp_path, sds)
        assert result == ""

    def test_combines_readme_and_whitepaper(self, tmp_path: Path):
        (tmp_path / "README.md").write_text("# README")
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "whitepaper.md").write_text("# Whitepaper")
        sds = SpecDriftSources(readme="README.md", whitepaper="docs/whitepaper.md")
        result = _collect_docs(tmp_path, sds)
        assert "README" in result
        assert "Whitepaper" in result


# `class TestGenerateSpecDriftLLM` used to sit here holding a `_setup_repo`
# helper and no test methods at all — dead code that read as coverage for a
# field nothing populates. Its fixture now drives the real contract below. (#3260)


class TestRunDocReconLLM:

    def _drifting_repo(self, tmp_path: Path) -> Path:
        """A repo whose README and NatSpec disagree about the vesting curve."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text(
            "// SPDX\ncontract Vault {\n"
            "  /// @notice Cliff vesting over 6 months\n"
            "  function vest() public { /* actually linear */ }\n"
            "}"
        )
        (tmp_path / "README.md").write_text(
            "# Vault\nLinear vesting over 12 months.\nCapped supply at 1M."
        )
        return tmp_path

    def test_orchestrator_default_no_llm(self, tmp_path: Path):
        # `specDrift == []` on a bare tmp_path was trivially true — the producer
        # never assigns the field, so the assertion held even with the whole
        # spec-drift plumbing deleted. Drive a repo that *does* drift and pin
        # both halves of the real contract: the producer locates the documents
        # (specDriftSources) and deliberately leaves the drift items themselves
        # to the agent, so an empty specDrift is a documented hand-off rather
        # than a producer that silently did nothing. (#3260)
        repo = self._drifting_repo(tmp_path)
        result = run_doc_recon(repo, {}, {}, output_dir=tmp_path / "out")
        assert result.specDriftSources.readme == "README.md"
        assert result.specDrift == []


# ── regression tests ───────────────────────────────────────────────────────


def test_scan_ignores_identifiers_ending_in_a_marker_word(tmp_path: Path) -> None:
    # Without a leading word boundary every identifier ending in a marker word
    # matched, so routine debug hooks (`emit Debug(x)`, `bool public debug`) and
    # names like `whack`/`subtemp` were reported as developer-flagged concerns —
    # fabricated markers that bury the real TODO/FIXME. (#3027)
    _write(
        tmp_path / "src" / "Vault.sol",
        "emit Debug(x);\n"
        "bool public debug;\n"
        "event LogDebug();\n"
        "function whack() public {}\n"
        "address subtemp;\n",
    )
    assert _scan_todo_fixme_hack(tmp_path) == []


def test_scan_still_flags_real_markers_after_boundary_fix(tmp_path: Path) -> None:
    # The leading \b must not cost us the genuine markers, including one that
    # follows punctuation rather than a space. (#3027)
    _write(
        tmp_path / "src" / "Vault.sol",
        "// BUG: allowance not decremented\n"
        "/*TODO: add reentrancy guard*/\n",
    )
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 2


def test_scan_finds_monorepo_contracts(tmp_path: Path) -> None:
    # Contracts under packages/core/contracts/ matched none of the four
    # hard-coded top-level directory names, so a monorepo target reported zero
    # markers however many its sources carried. (#3031)
    _write(
        tmp_path / "packages" / "core" / "contracts" / "V.sol",
        "// TODO: fix rounding\n",
    )
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 1
    assert "packages/core/contracts/V.sol" in hits[0]


def test_scan_excludes_test_and_mock_scaffolding(tmp_path: Path) -> None:
    # Test scaffolding under src/test/ both got its own TODOs reported as target
    # concerns and stopped the walk before the real contracts/ tree. (#3031)
    _write(tmp_path / "src" / "test" / "VaultTest.sol", "// TODO: scaffolding\n")
    _write(tmp_path / "src" / "mocks" / "MockToken.sol", "// FIXME: stub\n")
    _write(tmp_path / "contracts" / "Vault.sol", "// TODO: real marker\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 1
    assert "Vault.sol" in hits[0]


def test_scan_excludes_vendored_dependencies(tmp_path: Path) -> None:
    # Vendored deps under lib/ and node_modules/ are not the audited system;
    # their markers must not dilute the target's. (#3031)
    _write(tmp_path / "lib" / "oz" / "ERC20.sol", "// TODO: upstream\n")
    _write(tmp_path / "node_modules" / "dep" / "D.sol", "// HACK: upstream\n")
    _write(tmp_path / "src" / "Vault.sol", "// TODO: ours\n")
    hits = _scan_todo_fixme_hack(tmp_path)
    assert len(hits) == 1
    assert "src/Vault.sol" in hits[0]


def test_collect_docs_truncates_oversized_readme(tmp_path: Path) -> None:
    # A README larger than the 60k budget was dropped in full, producing an
    # empty collected-docs that reads exactly like "this target ships no docs" —
    # the spec-drift work then ran with no specification at all. (#3034)
    (tmp_path / "README.md").write_text("SPEC-HEAD\n" + ("x" * 70_000))
    sds = SpecDriftSources(readme="README.md")
    result = _collect_docs(tmp_path, sds)
    assert "SPEC-HEAD" in result
    assert "truncated" in result
    assert len(result) <= 60_000


def test_collect_docs_truncation_respects_the_budget(tmp_path: Path) -> None:
    # Truncating instead of dropping must not overshoot the budget the caller
    # asked for, marker included. (#3034)
    (tmp_path / "README.md").write_text("SPEC-HEAD\n" + ("A" * 1000))
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "whitepaper.md").write_text("B" * 1000)
    sds = SpecDriftSources(readme="README.md", whitepaper="docs/whitepaper.md")
    result = _collect_docs(tmp_path, sds, max_chars=200)
    assert len(result) <= 200
    assert result.startswith("## README.md")
    assert "SPEC-HEAD" in result
    assert "truncated" in result


def test_run_doc_recon_notes_flag_truncated_docs(tmp_path: Path) -> None:
    # recon.notes reported availability purely from the collected length, so a
    # clipped excerpt was indistinguishable from the full specification. (#3034)
    _write(tmp_path / "README.md", "# Proj\n" + ("y" * 80_000))
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert "collected-docs.txt" in result.notes
    assert "clipped" in result.notes


def test_run_doc_recon_scans_rust_without_soroban_framework(tmp_path: Path) -> None:
    # The Rust scanner ran only when the framework string said "soroban", and
    # detect_framework never returns any other Rust ecosystem — so an Anchor
    # program's markers were reported as zero. (#3035)
    _write(
        tmp_path / "programs" / "vault" / "src" / "lib.rs",
        "// TODO: missing signer check\n",
    )
    result = run_doc_recon(
        tmp_path, {"target": {"framework": ""}}, {}, output_dir=tmp_path / "out",
    )
    assert any("missing signer check" in t for t in result.gitHistory.todoFixmeHack)


def test_run_doc_recon_scans_cairo_and_move_sources(tmp_path: Path) -> None:
    # Same dispatch bug for the other packs: a Cairo or Move target ran the
    # Solidity-only scanner and found nothing. (#3035)
    _write(tmp_path / "src" / "vault.cairo", "// TODO: cairo marker\n")
    _write(tmp_path / "sources" / "vault.move", "// FIXME: move marker\n")
    result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    todos = result.gitHistory.todoFixmeHack
    assert any("cairo marker" in t for t in todos)
    assert any("move marker" in t for t in todos)


def test_run_doc_recon_reads_history_from_a_worktree(tmp_path: Path) -> None:
    # In a git worktree (or a submodule) `.git` is a file holding `gitdir: …`,
    # so the is_dir() test dropped recent changes, contributors and the
    # changelog for a target whose history was fully readable. (#3039)
    (tmp_path / ".git").write_text("gitdir: /elsewhere/.git/worktrees/wt\n")
    _write(tmp_path / "src" / "V.sol", "// TODO: check\n")
    import subprocess
    with patch(f"{MOD}.run") as m, patch(f"{MOD}.which") as w:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc1234 feat: add vault\n", stderr="",
        )
        w.return_value = None  # no git-cliff
        result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert result.gitHistory.recentChanges == ["abc1234 feat: add vault"]
    assert result.gitHistory.contributorCount == 1



# ── docs above a sub-project are still found (#3313) ───────────────────────

class TestDocRoots:
    def _tree(self, tmp_path):
        # The audited tree is the Solidity half of a monorepo; the spec is at
        # the parent level, which is where it lives in practice.
        root = tmp_path / "project"
        (root / "docs" / "design").mkdir(parents=True)
        (root / "spec").mkdir()
        (root / "README.md").write_text("# Project\n")
        (root / "docs" / "design" / "mint-lock.md").write_text("reward policy\n")
        (root / "spec" / "batch.md").write_text("batch spec\n")
        sub = root / "solidity"
        (sub / "contracts").mkdir(parents=True)
        return root, sub

    def test_parent_project_root_is_searched(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.doc_recon import doc_roots
        root, sub = self._tree(tmp_path)
        assert root in doc_roots(sub)

    def test_docs_one_level_up_are_collected(self, tmp_path):
        """Rooted only at the audited sub-project, policy reconstruction read no
        documents at all and reported "no policy-bearing docs found"."""
        from audit_core.phases.p1_fingerprinting.doc_recon import (
            _collect_docs,
            _detect_spec_drift_sources,
            _doc_files,
        )
        _root, sub = self._tree(tmp_path)
        names = {p.name for p in _doc_files(sub)}
        assert {"mint-lock.md", "batch.md"} <= names
        text = _collect_docs(sub, _detect_spec_drift_sources(sub))
        assert "reward policy" in text and "batch spec" in text

    def test_an_unrelated_parent_is_not_walked_into(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.doc_recon import doc_roots
        lone = tmp_path / "scratch" / "repo"
        (lone / "contracts").mkdir(parents=True)
        # The parent carries no docs and no README, so it is not a project root.
        assert doc_roots(lone) == [lone]


# ── #3409: the spec is often a README at a root, and was never read ─────────


def _contest_snapshot(root):
    """The reported layout: the spec is `code/README.md`, no docs/ anywhere."""
    (root / "contracts" / "contracts").mkdir(parents=True)
    (root / "README.md").write_text(
        "# Kuiper\n\nBaskets are ERC20 tokens holding ERC20s. The publisher "
        "pays a streaming fee. Rebalances happen by auction.\n")
    (root / "contracts" / "CONTEST-README.md").write_text(
        "# Contest\n\nThe sponsor is most concerned about the auction.\n")
    (root / "contracts" / "contracts" / "Basket.sol").write_text("contract B {}")


class TestARootReadmeIsADocument:
    def test_a_root_readme_is_collected(self, tmp_path):
        # `doc_roots` uses the presence of a README to decide that a directory
        # IS a project root, and `_doc_files` then declined to read it: only
        # `<root>/<doc dir>/**/*.md` was ever collected. On a contest snapshot
        # the README is the entire specification.
        from audit_core.phases.p1_fingerprinting.doc_recon import _doc_files

        _contest_snapshot(tmp_path)
        names = {p.name for p in _doc_files(tmp_path / "contracts")}
        assert "README.md" in names
        assert "CONTEST-README.md" in names

    def test_the_sibling_spec_names_are_collected_too(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.doc_recon import _doc_files

        for name in ("SPEC.md", "ARCHITECTURE.md", "DESIGN.md", "WHITEPAPER.md"):
            (tmp_path / name).write_text(f"# {name}\n")
        (tmp_path / "CHANGELOG.md").write_text("# changes\n")
        names = {p.name for p in _doc_files(tmp_path)}
        assert {"SPEC.md", "ARCHITECTURE.md", "DESIGN.md",
                "WHITEPAPER.md"} <= names
        # …and it stays a filter, not a whole-tree sweep.
        assert "CHANGELOG.md" not in names

    def test_doc_directory_collection_is_unchanged(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.doc_recon import _doc_files

        (tmp_path / "docs" / "design").mkdir(parents=True)
        (tmp_path / "docs" / "design" / "flows.md").write_text("# flows\n")
        assert "flows.md" in {p.name for p in _doc_files(tmp_path)}

    def test_the_empty_result_names_the_search_not_the_target(self, tmp_path):
        # "Searched 0 documents" is honest but reads as "this target has no
        # docs" — a property of the target — when it is a property of the
        # search.
        from audit_core.phases.p1_fingerprinting.doc_recon import (
            doc_search_description,
        )

        description = doc_search_description(tmp_path)
        assert "docs/" in description
        assert "readme" in description
        assert str(tmp_path) in description


class TestThePolicyLaneGetsSomethingToDiff:
    def test_a_readme_only_target_reconstructs_policies(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.expected_policies import (
            run_expected_policies,
        )

        _contest_snapshot(tmp_path)
        (tmp_path / "README.md").write_text(
            "# Kuiper\n\n"
            "The publisher must not be able to change the weights while an "
            "auction is ongoing. The fee must never exceed 10% per year. "
            "Only the publisher may propose a new index.\n")
        result = run_expected_policies(str(tmp_path / "contracts"))
        assert result["policyCount"] > 0, result["notes"]

    def test_the_empty_note_says_how_hard_anyone_looked(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.expected_policies import (
            run_expected_policies,
        )

        (tmp_path / "src").mkdir()
        result = run_expected_policies(str(tmp_path))
        assert result["policyCount"] == 0
        assert "Searched 0 document(s)" in result["notes"]
        assert "docs/" in result["notes"]
        assert "readme" in result["notes"]
