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
    _collect_sources,
    _detect_spec_drift_sources,
    _git_contributor_count,
    _git_recent_changes,
    _scan_todo_fixme_hack,
    generate_spec_drift_llm,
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


# ── LLM spec-drift tests ────────────────────────────────────────────────

LLM = "audit_core.llm"
MOD = "audit_core.phases.p1_fingerprinting.doc_recon"


class TestCollectSourcesDocRecon:
    def test_collects_sol_files(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("// SPDX\ncontract Vault {}")
        result = _collect_sources(tmp_path)
        assert "Vault.sol" in result
        assert "contract Vault" in result

    def test_skips_dependencies(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        lib = src / "node_modules"
        lib.mkdir()
        (lib / "Dep.sol").write_text("contract Dep {}")
        result = _collect_sources(tmp_path)
        assert "Vault" in result
        assert "Dep" not in result

    def test_returns_empty_when_no_sol(self, tmp_path: Path):
        result = _collect_sources(tmp_path)
        assert result == ""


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


class TestGenerateSpecDriftLLM:
    def _setup_repo(self, tmp_path: Path) -> Path:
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

    def test_detects_drift(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        llm_response = {
            "specDrift": [
                {
                    "docSource": "README.md",
                    "claim": "Linear vesting over 12 months",
                    "actual": "Code implements cliff vesting over 6 months",
                    "severity": "high",
                    "location": "src/Vault.sol:vest()",
                },
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            items = generate_spec_drift_llm(repo, sds, {})
        assert len(items) == 1
        assert items[0].docSource == "README.md"
        assert items[0].claim == "Linear vesting over 12 months"
        assert items[0].severity == "high"
        assert items[0].location == "src/Vault.sol:vest()"

    def test_skips_when_llm_unavailable(self, tmp_path: Path):
        with patch(f"{LLM}.available", return_value=False):
            items = generate_spec_drift_llm(tmp_path, SpecDriftSources(), {})
        assert items == []

    def test_skips_when_no_sources(self, tmp_path: Path):
        (tmp_path / "README.md").write_text("# Project")
        sds = SpecDriftSources(readme="README.md")
        with patch(f"{LLM}.available", return_value=True):
            items = generate_spec_drift_llm(tmp_path, sds, {})
        assert items == []

    def test_skips_when_no_docs(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        with patch(f"{LLM}.available", return_value=True):
            items = generate_spec_drift_llm(tmp_path, SpecDriftSources(), {})
        assert items == []

    def test_ignores_empty_claim(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        llm_response = {
            "specDrift": [
                {"docSource": "README.md", "claim": "", "actual": "something", "severity": "high", "location": ""},
                {"docSource": "README.md", "claim": "Valid claim", "actual": "Valid actual", "severity": "medium", "location": ""},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            items = generate_spec_drift_llm(repo, sds, {})
        assert len(items) == 1
        assert items[0].claim == "Valid claim"

    def test_ignores_empty_actual(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        llm_response = {
            "specDrift": [
                {"docSource": "X", "claim": "C", "actual": "", "severity": "high", "location": ""},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            items = generate_spec_drift_llm(repo, sds, {})
        assert items == []

    def test_defaults_invalid_severity_to_low(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        llm_response = {
            "specDrift": [
                {"docSource": "X", "claim": "C", "actual": "A", "severity": "MEGA", "location": ""},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            items = generate_spec_drift_llm(repo, sds, {})
        assert len(items) == 1
        assert items[0].severity == "low"

    def test_handles_llm_exception(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", side_effect=RuntimeError("boom")):
            items = generate_spec_drift_llm(repo, sds, {})
        assert items == []

    def test_saves_raw_output(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        sds = SpecDriftSources(readme="README.md")
        llm_response = {
            "specDrift": [
                {"docSource": "README.md", "claim": "C", "actual": "A", "severity": "high", "location": "x.sol"},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            generate_spec_drift_llm(repo, sds, {}, output_dir=out)
        saved = list(out.rglob("*llm-spec-drift*"))
        assert len(saved) == 1

    def test_handles_empty_response(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value={}):
            items = generate_spec_drift_llm(repo, sds, {})
        assert items == []

    def test_passes_fingerprint_contracts(self, tmp_path: Path):
        repo = self._setup_repo(tmp_path)
        sds = SpecDriftSources(readme="README.md")
        fp = {"contractNames": ["Vault", "Token"]}
        llm_response = {"specDrift": []}
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response) as mock_cj:
            generate_spec_drift_llm(repo, sds, fp)
        call_args = mock_cj.call_args
        assert "Vault" in call_args[0][1]


class TestRunDocReconLLM:
    def test_orchestrator_calls_llm_when_enabled(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        (tmp_path / "README.md").write_text("# V\nCapped supply.")
        llm_response = {
            "specDrift": [
                {"docSource": "README.md", "claim": "Capped supply", "actual": "No cap", "severity": "high", "location": "src/V.sol"},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            result = run_doc_recon(
                tmp_path, {}, {}, output_dir=tmp_path / "out", llm=True,
            )
        assert len(result.specDrift) == 1
        assert result.specDrift[0].claim == "Capped supply"
        assert result.specDrift[0].severity == "high"

    def test_orchestrator_skips_llm_when_disabled(self, tmp_path: Path):
        result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out", llm=False)
        assert result.specDrift == []

    def test_orchestrator_default_no_llm(self, tmp_path: Path):
        result = run_doc_recon(tmp_path, {}, {}, output_dir=tmp_path / "out")
        assert result.specDrift == []

    def test_spec_drift_in_to_dict(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        (tmp_path / "README.md").write_text("# V\nFee is 0.3%.")
        llm_response = {
            "specDrift": [
                {"docSource": "README.md", "claim": "Fee is 0.3%", "actual": "Fee is 0.5%", "severity": "medium", "location": "src/V.sol:fee()"},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            result = run_doc_recon(
                tmp_path, {}, {}, output_dir=tmp_path / "out", llm=True,
            )
        d = result.to_dict()
        assert "specDrift" in d
        assert len(d["specDrift"]) == 1
        assert d["specDrift"][0]["claim"] == "Fee is 0.3%"
