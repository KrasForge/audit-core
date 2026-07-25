"""The MCP surface must honour the same configuration the CLI does.

CLAUDE.md designates the MCP server as the primary agent-driven interface, so a
knob the CLI wires and the MCP tool drops is dead on the path that actually gets
used. Three such gaps shipped:

* **#2196** — the CLI resolved ``disclosure-policy.{json,toml}`` and passed it to
  ``run_disclosure_embargo``; the MCP tool did not, so every MCP-driven run fell
  back to ``default_policy()``: a 30-day embargo where the repo's policy said 7,
  no #1246 escalation chain, no safe-harbor template.
* **#2226** — both p7 orchestrators accept a ``params`` dict for the tunable
  platform thresholds and the CLI forwards it; the MCP tools dropped it. The
  Sherlock floors *invalidate* findings, so a contest running non-default
  thresholds had findings downgraded against the wrong bar.
* **#2222** — 7A.5 accepted ``prior_findings`` / ``engagement`` but no entry
  point supplied them, so cross-engagement known-issue matching (#1295) was
  unreachable from the shipped pipeline while the docs described it as live.

Each test drives both entry points over the same repo and asserts they agree.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from audit_core.phases.p8_reporting.disclosure_embargo import run_disclosure_embargo
from audit_core.phases.p8_reporting.disclosure_policy import load_disclosure_policy

_TRIAGED = {"findings": [
    {"id": "H-01", "title": "drain", "severity": "high",
     "impactCategory": "theft"},
]}


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload))


def _repo_with_policy(tmp_path: Path) -> Path:
    repo = tmp_path / "target"
    (repo / "audit-output" / "p7_severity_triage").mkdir(parents=True)
    _write(repo / "audit-output" / "p7_severity_triage" / "triaged-findings.json",
           _TRIAGED)
    (repo / "disclosure-policy.json").write_text(json.dumps({
        "platform": "immunefi",
        "embargoDays": {"high": 7},
        "safeHarbor": {
            "template": "Immunefi safe-harbor v2",
            "contact": "security@vendor.io",
            "escalation": ["cto@vendor.io", "immunefi-triage"],
        },
    }))
    return repo


# ── #2196 — disclosure policy on the MCP path ────────────────────────────


def test_mcp_disclosure_applies_the_repo_policy(tmp_path: Path) -> None:
    from audit_core.mcp_server import disclosure

    repo = _repo_with_policy(tmp_path)

    # CLI-equivalent: resolve the policy and pass it, as _cmd_disclosure does.
    policy = load_disclosure_policy(repo, None, None)
    cli_result = run_disclosure_embargo(
        _TRIAGED, None, report_date="2026-01-01", today="2026-01-01",
        vendor_ack_days=3, fix_days=30, policy=policy,
    )

    mcp_result = asyncio.run(disclosure(
        str(repo), report_date="2026-01-01", today="2026-01-01",
    ))

    for key in ("platform", "publicOn", "disclosureMode", "safeHarborTemplate"):
        assert mcp_result.get(key) == cli_result.get(key), (
            f"{key}: MCP {mcp_result.get(key)!r} != CLI {cli_result.get(key)!r}"
        )
    assert mcp_result.get("escalation") == cli_result.get("escalation")
    # And the policy actually took effect rather than silently defaulting.
    assert mcp_result.get("platform") == "immunefi"
    assert mcp_result.get("safeHarborTemplate") == "Immunefi safe-harbor v2"


def test_mcp_disclosure_platform_override(tmp_path: Path) -> None:
    from audit_core.mcp_server import disclosure

    repo = _repo_with_policy(tmp_path)
    result = asyncio.run(disclosure(
        str(repo), report_date="2026-01-01", today="2026-01-01",
        platform="sherlock",
    ))
    assert result.get("platform") == "sherlock"


def test_mcp_disclosure_without_a_policy_still_works(tmp_path: Path) -> None:
    from audit_core.mcp_server import disclosure

    repo = tmp_path / "bare"
    _write(repo / "audit-output" / "p7_severity_triage" / "triaged-findings.json",
           _TRIAGED)
    result = asyncio.run(disclosure(str(repo), report_date="2026-01-01"))
    assert result.get("embargoes")


# ── #2226 — p7 params on the MCP path ────────────────────────────────────


def test_mcp_severity_tools_accept_params() -> None:
    """Both tools must expose a `params` parameter at all — neither did."""
    import inspect

    from audit_core.mcp_server import severity_calibration, severity_triage

    for tool in (severity_calibration, severity_triage):
        fn = getattr(tool, "fn", tool)
        assert "params" in inspect.signature(fn).parameters, (
            f"{fn.__name__} exposes no params — the Immunefi payout bands and "
            f"the Sherlock loss floors stay pinned to defaults on the MCP path"
        )


def test_mcp_params_resolve_from_a_conventional_params_json(tmp_path: Path) -> None:
    from audit_core.mcp_server import _params

    repo = tmp_path / "target"
    repo.mkdir()
    out = repo / "audit-output"
    out.mkdir()
    assert _params(out, repo) is None

    (out / "params.json").write_text(json.dumps({"sherlock": {"medAbs": 500.0}}))
    assert _params(out, repo) == {"sherlock": {"medAbs": 500.0}}

    # An explicit object wins over the file.
    merged = _params(out, repo, {"sherlock": {"medAbs": 1.0}})
    assert merged["sherlock"]["medAbs"] == 1.0


def test_mcp_params_degrade_on_malformed_file(tmp_path: Path) -> None:
    from audit_core.mcp_server import _params

    repo = tmp_path / "target"
    repo.mkdir()
    out = repo / "audit-output"
    out.mkdir()
    (out / "params.json").write_text("{not json")
    assert _params(out, repo) is None


def test_sherlock_floor_actually_moves_with_params() -> None:
    """The knob is load-bearing: it decides whether a Medium is `invalid`."""
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        apply_sherlock_loss_floor,
    )

    default_sev, _ = apply_sherlock_loss_floor("medium", 50.0, 100_000.0)
    tuned_sev, _ = apply_sherlock_loss_floor(
        "medium", 50.0, 100_000.0, params={"sherlock": {"medAbs": 1_000.0}},
    )
    assert default_sev != tuned_sev


# ── #2222 — cross-engagement known-issue matching is reachable ───────────


def test_severity_prep_exposes_prior_findings_on_both_surfaces() -> None:
    import inspect

    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import severity_prep

    sub = _subparser_action(build_parser(include_packs=False))
    opts = {a.dest for a in sub.choices["severity-prep"]._actions}
    assert "prior_findings" in opts, "severity-prep has no --prior-findings"
    assert "engagement" in opts, "severity-prep has no --engagement"

    fn = getattr(severity_prep, "fn", severity_prep)
    params = inspect.signature(fn).parameters
    assert "prior_findings" in params
    assert "engagement" in params


def test_prior_engagement_recurrence_is_flagged(tmp_path: Path) -> None:
    """A prior finding at the same locus must produce
    matchSource == 'prior-engagement' and a non-empty priorEngagementRef —
    the #1295 half that was unreachable."""
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    validated = {"findings": [{
        "id": "CAND-001", "title": "Share inflation via first-depositor attack",
        "severity": "high", "classification": "dilution",
        "affectedCode": "src/Vault.sol:42",
        "rootCause": "empty-vault share rounding",
    }]}
    prior = [{
        "id": "F-09", "title": "Share inflation via first-depositor attack",
        "classification": "dilution", "affectedCode": "src/Vault.sol:42",
        "rootCause": "empty-vault share rounding",
        "recommendation": "seed the vault on deploy",
    }]

    result = run_automated_severity_prep(
        tmp_path, validated, {}, {}, {}, output_dir=tmp_path,
        prior_findings=prior, engagement="acme-2025",
    )
    dup = result.findings[0].duplicateLikelihood
    assert dup.matchSource == "prior-engagement", (
        f"matchSource={dup.matchSource!r}, priorEngagementRef="
        f"{dup.priorEngagementRef!r}"
    )
    assert dup.priorEngagementRef


def test_no_prior_findings_leaves_the_reference_empty(tmp_path: Path) -> None:
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    validated = {"findings": [{"id": "CAND-001", "title": "x", "severity": "high"}]}
    result = run_automated_severity_prep(
        tmp_path, validated, {}, {}, {}, output_dir=tmp_path,
    )
    assert result.findings[0].duplicateLikelihood.priorEngagementRef == ""


# ── #2205 — report_date is reachable, so a re-run is byte-stable ─────────


def test_report_date_is_exposed_on_both_surfaces() -> None:
    import inspect

    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import report_prep

    sub = _subparser_action(build_parser(include_packs=False))
    opts = {a.dest for a in sub.choices["report-prep"]._actions}
    assert "report_date" in opts, "report-prep has no --report-date"

    fn = getattr(report_prep, "fn", report_prep)
    assert "report_date" in inspect.signature(fn).parameters


def test_report_date_makes_the_stamp_deterministic(tmp_path: Path) -> None:
    from audit_core.phases.p8_reporting.automated_report_prep import (
        run_automated_report_prep,
    )

    triaged = {"findings": [{"id": "F-1", "title": "x", "severity": "high"}]}
    a = run_automated_report_prep(
        tmp_path, triaged, {}, {}, {}, {}, {}, output_dir=tmp_path,
        report_date="2026-01-15",
    )
    b = run_automated_report_prep(
        tmp_path, triaged, {}, {}, {}, {}, {}, output_dir=tmp_path,
        report_date="2026-01-15",
    )
    assert a.meta.date == b.meta.date == "2026-01-15"


@pytest.mark.parametrize("stamp", ["2026-01-15", ""])
def test_mcp_report_prep_accepts_a_report_date(tmp_path: Path, stamp: str) -> None:
    from audit_core.mcp_server import report_prep

    repo = tmp_path / "target"
    _write(repo / "audit-output" / "p7_severity_triage" / "triaged-findings.json",
           {"findings": [{"id": "F-1", "title": "x", "severity": "high"}]})
    result = asyncio.run(report_prep(str(repo), report_date=stamp))
    if stamp:
        assert result["meta"]["date"] == stamp


def test_report_prep_defaults_its_date_from_the_disclosure_plan(tmp_path: Path) -> None:
    """The 8.6 disclosure command already exposed --report-date, so the two p8
    artefacts could disagree about the report date. (#2205)"""
    from audit_core.mcp_server import report_prep

    repo = tmp_path / "target"
    _write(repo / "audit-output" / "p7_severity_triage" / "triaged-findings.json",
           {"findings": [{"id": "F-1", "title": "x", "severity": "high"}]})
    _write(repo / "audit-output" / "p8_reporting" / "disclosure.json",
           {"reportDate": "2026-03-09", "embargoes": []})

    result = asyncio.run(report_prep(str(repo)))
    assert result["meta"]["date"] == "2026-03-09"
