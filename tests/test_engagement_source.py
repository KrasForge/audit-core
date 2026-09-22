"""Tests for Phase 0.0 — Engagement Source (bounty competition → repo link).

Covers the entry-point step that records the bounty competition link and, if
available, the resolved GitHub repo link into scope.json's ``source`` block:
platform detection, GitHub-URL canonicalisation, the non-destructive scope
merge, the CLI/MCP round-trips, that ``scope_recon`` preserves the block, and
that ``intake`` surfaces both URLs in its questionnaire.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from audit_core.cli import build_parser
from audit_core.mcp_server import mcp
from audit_core.models import EngagementSource, ScopeArtefact
from audit_core.output_location import default_output_dir
from audit_core.phases.p0_scoping.engagement_source import (
    _PLATFORM_HOSTS,
    build_engagement_source,
    detect_platform,
    normalise_platform,
    normalize_repo_url,
    platform_override,
    record_engagement_source,
    run_engagement_source,
)
from audit_core.phases.p0_scoping.intake_readiness import build_questionnaire
from audit_core.phases.p0_scoping.scope_recon import run_scope_recon


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model ───────────────────────────────────────────────────────────────────


def test_scope_artefact_has_source_default() -> None:
    s = ScopeArtefact()
    assert isinstance(s.source, EngagementSource)
    assert s.source.competitionUrl == ""
    assert s.source.platform == ""
    assert s.source.repositoryUrl == ""
    # round-trips through to_dict()
    assert s.to_dict()["source"] == {
        "competitionUrl": "", "platform": "", "repositoryUrl": "",
    }


def test_scope_template_carries_source_block() -> None:
    tmpl = (Path(__file__).resolve().parent.parent
            / "src" / "audit_core" / "json" / "p0_scoping" / "scope.json")
    data = json.loads(tmpl.read_text())
    assert data["source"] == {
        "competitionUrl": "", "platform": "", "repositoryUrl": "",
    }


# ── platform detection ──────────────────────────────────────────────────────


def test_detect_platform_known_hosts() -> None:
    cases = {
        "https://cantina.xyz/competitions/abc": "cantina",
        "https://code4rena.com/audits/2024-01-foo": "code4rena",
        "https://audits.sherlock.xyz/contests/123": "sherlock",
        "https://immunefi.com/bug-bounty/foo/": "immunefi",
        "https://codehawks.cyfrin.io/c/2024-foo": "codehawks",
        "https://hackenproof.com/programs/x": "hackenproof",
    }
    for url, expected in cases.items():
        assert detect_platform(url) == expected, url


def test_detect_platform_bare_host_without_scheme() -> None:
    # A URL pasted without a scheme puts the host in urlparse().path.
    assert detect_platform("cantina.xyz/competitions/x") == "cantina"


def test_detect_platform_unknown_and_empty() -> None:
    assert detect_platform("https://example.com/private-audit") == ""
    assert detect_platform("") == ""
    assert detect_platform(None) == ""  # type: ignore[arg-type]


# ── GitHub URL normalisation ────────────────────────────────────────────────


def test_normalize_repo_url_variants() -> None:
    cases = {
        "https://github.com/Owner/Repo.git": "https://github.com/Owner/Repo",
        "git@github.com:Owner/Repo.git": "https://github.com/Owner/Repo",
        "https://github.com/Owner/Repo/tree/main/src":
            "https://github.com/Owner/Repo",
        "https://github.com/Owner/Repo": "https://github.com/Owner/Repo",
        "": "",
    }
    for url, expected in cases.items():
        assert normalize_repo_url(url) == expected, url


def test_normalize_repo_url_scrubs_credentials() -> None:
    got = normalize_repo_url("https://ghp_secrettoken@github.com/Owner/Repo")
    assert got == "https://github.com/Owner/Repo"
    assert "ghp_secrettoken" not in got


def test_normalize_repo_url_does_not_trust_github_text_in_foreign_path() -> None:
    url = "https://example.test/a/github.com/owner/repo"
    assert normalize_repo_url(url) == url


def test_build_engagement_source() -> None:
    src = build_engagement_source(
        "https://cantina.xyz/competitions/x", "git@github.com:O/R.git")
    assert src.competitionUrl == "https://cantina.xyz/competitions/x"
    assert src.platform == "cantina"
    assert src.repositoryUrl == "https://github.com/O/R"


# ── non-destructive scope merge ─────────────────────────────────────────────


def test_record_into_empty_scope() -> None:
    s = record_engagement_source(
        {}, "https://cantina.xyz/competitions/x", "https://github.com/O/R")
    assert s["source"] == {
        "competitionUrl": "https://cantina.xyz/competitions/x",
        "platform": "cantina",
        "repositoryUrl": "https://github.com/O/R",
    }
    assert s["engagement"]["platform"] == "cantina"
    assert s["target"]["repository"] == "https://github.com/O/R"


def test_record_preserves_existing_platform_and_repo() -> None:
    prior = {
        "engagement": {"platform": "code4rena"},
        "target": {"repository": "https://github.com/keep/it"},
    }
    s = record_engagement_source(prior, "https://cantina.xyz/x")
    # existing platform/repo are not clobbered by the competition URL
    assert s["engagement"]["platform"] == "code4rena"
    assert s["target"]["repository"] == "https://github.com/keep/it"
    # the repo link is optional — "if available"
    assert s["source"]["repositoryUrl"] == ""
    assert s["source"]["platform"] == "cantina"


def test_record_tolerates_mistyped_scope() -> None:
    # untrusted / malformed scope shapes degrade to sane defaults, no raise
    for bad in (None, [], "nope", {"engagement": None, "target": [1, 2]}):
        s = record_engagement_source(bad, "https://sherlock.xyz/x", "")
        assert s["source"]["platform"] == "sherlock"


def test_run_engagement_source_returns_merged_dict() -> None:
    merged = run_engagement_source(
        {}, "https://immunefi.com/bounty/x", "https://github.com/O/R")
    assert merged["source"]["platform"] == "immunefi"


def test_run_engagement_source_repo_only() -> None:
    # /audit <github-link> — no competition page, just a repo
    merged = run_engagement_source({}, "", "https://github.com/O/R")
    assert merged["source"]["competitionUrl"] == ""
    assert merged["source"]["platform"] == ""
    assert merged["source"]["repositoryUrl"] == "https://github.com/O/R"
    assert merged["target"]["repository"] == "https://github.com/O/R"


def test_run_engagement_source_competition_only() -> None:
    # /audit <competition-link> — repo resolved later, left empty for now
    merged = run_engagement_source({}, "https://cantina.xyz/x", "")
    assert merged["source"]["platform"] == "cantina"
    assert merged["source"]["repositoryUrl"] == ""


def test_run_engagement_source_requires_at_least_one_link() -> None:
    import pytest

    with pytest.raises(ValueError):
        run_engagement_source({}, "", "")
    with pytest.raises(ValueError):
        run_engagement_source({}, "   ", None)  # type: ignore[arg-type]


# ── scope_recon preserves the source block ──────────────────────────────────


def test_scope_recon_preserves_prior_source(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "src" / "A.sol", "pragma solidity ^0.8.0; contract A {}")
    p0 = default_output_dir(tmp_path) / "p0_scoping"
    p0.mkdir(parents=True)
    _write(p0 / "scope.json", json.dumps({
        "source": {
            "competitionUrl": "https://code4rena.com/a",
            "platform": "code4rena",
            "repositoryUrl": "https://github.com/o/r",
        },
    }))
    scope = run_scope_recon(tmp_path, output_dir=p0, skip_tools=True)
    d = scope.to_dict()
    assert d["source"]["platform"] == "code4rena"
    assert d["engagement"]["platform"] == "code4rena"
    # no git remote (skip_tools) → repository back-filled from the source link
    assert d["target"]["repository"] == "https://github.com/o/r"


def test_scope_recon_no_prior_source_is_empty(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    scope = run_scope_recon(tmp_path, output_dir=tmp_path / "out", skip_tools=True)
    assert scope.source == EngagementSource()


# ── intake questionnaire seeding ────────────────────────────────────────────


def test_intake_questionnaire_seeds_source_urls() -> None:
    q = build_questionnaire({
        "source": {
            "competitionUrl": "https://cantina.xyz/x",
            "platform": "cantina",
            "repositoryUrl": "https://github.com/O/R",
        },
    })
    assert q["bountyCompetitionUrl"] == "https://cantina.xyz/x"
    assert q["githubRepoUrl"] == "https://github.com/O/R"
    assert q["platform"] == "cantina"


def test_intake_questionnaire_repo_falls_back_to_target() -> None:
    # no source.repositoryUrl → fall back to target.repository
    q = build_questionnaire({
        "source": {"competitionUrl": "https://cantina.xyz/x", "platform": "cantina"},
        "target": {"repository": "https://github.com/fallback/repo"},
    })
    assert q["githubRepoUrl"] == "https://github.com/fallback/repo"


# ── CLI round-trip ──────────────────────────────────────────────────────────


def test_cli_engagement_source_writes_scope(tmp_path: Path, capsys) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    parser = build_parser()
    args = parser.parse_args([
        "engagement-source", str(tmp_path),
        "--competition-url", "https://cantina.xyz/competitions/abc",
        "--repo-url", "git@github.com:Owner/Repo.git",
    ])
    args.func(args)
    capsys.readouterr()  # swallow the printed JSON
    scope_path = default_output_dir(tmp_path) / "p0_scoping" / "scope.json"
    assert scope_path.exists()
    data = json.loads(scope_path.read_text())
    assert data["source"]["platform"] == "cantina"
    assert data["source"]["repositoryUrl"] == "https://github.com/Owner/Repo"


def test_cli_engagement_source_repo_only(tmp_path: Path, capsys) -> None:
    # /audit <github-link>: --competition-url omitted, only --repo-url
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    parser = build_parser()
    args = parser.parse_args([
        "engagement-source", str(tmp_path),
        "--repo-url", "https://github.com/Owner/Repo",
    ])
    args.func(args)
    capsys.readouterr()
    data = json.loads(
        (default_output_dir(tmp_path) / "p0_scoping" / "scope.json").read_text())
    assert data["source"]["repositoryUrl"] == "https://github.com/Owner/Repo"
    assert data["source"]["competitionUrl"] == ""


def test_cli_engagement_source_requires_a_link(tmp_path: Path) -> None:
    import pytest

    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    parser = build_parser()
    args = parser.parse_args(["engagement-source", str(tmp_path)])
    with pytest.raises(SystemExit):
        args.func(args)


def test_cli_alias_es_is_registered() -> None:
    from audit_core.cli import _subparser_action

    sub = _subparser_action(build_parser(include_packs=False))
    assert "engagement-source" in sub.choices
    assert "es" in sub.choices
    # alias points at the same subparser object
    assert sub.choices["es"] is sub.choices["engagement-source"]


# ── MCP round-trip ──────────────────────────────────────────────────────────


def test_mcp_engagement_source_tool(tmp_path: Path) -> None:
    result = asyncio.run(mcp.call_tool("engagement_source", {
        "repo": str(tmp_path),
        "competition_url": "https://code4rena.com/audits/2024-foo",
        "repo_url": "https://github.com/O/R",
    }))
    data = json.loads(result[0].text)
    assert data["source"]["platform"] == "code4rena"
    assert data["source"]["repositoryUrl"] == "https://github.com/O/R"
    scope_path = default_output_dir(tmp_path) / "p0_scoping" / "scope.json"
    assert scope_path.exists()


def test_mcp_engagement_source_repo_only(tmp_path: Path) -> None:
    # /audit <github-link> via MCP: competition_url omitted entirely
    result = asyncio.run(mcp.call_tool("engagement_source", {
        "repo": str(tmp_path),
        "repo_url": "https://github.com/O/R",
    }))
    data = json.loads(result[0].text)
    assert data["source"]["repositoryUrl"] == "https://github.com/O/R"
    assert data["source"]["competitionUrl"] == ""
    assert data["source"]["platform"] == ""


def test_mcp_tool_registered_and_grouped_p0() -> None:
    from audit_core.mcp_server import _GROUP_MAP

    assert "engagement_source" in mcp._tool_manager._tools
    assert _GROUP_MAP.get("engagement_source") == "p0"


# ── markdown render ─────────────────────────────────────────────────────────


def test_render_scope_includes_engagement_source() -> None:
    from audit_core.render import render

    s = ScopeArtefact()
    s.source = EngagementSource(
        competitionUrl="https://cantina.xyz/x",
        platform="cantina",
        repositoryUrl="https://github.com/O/R",
    )
    md = render("scope.json", s.to_dict())
    assert "Engagement Source" in md
    assert "cantina" in md
    assert "https://github.com/O/R" in md


# ── regression: host-label platform matching (#2866) ────────────────────────


def test_detect_platform_rejects_lookalike_hosts() -> None:
    # Platform detection was an unanchored substring test, so any typosquat that
    # merely contained a platform host scored that platform's slug — and that
    # slug picks the p7 severity rubric and the p8 disclosure policy for the
    # whole engagement. A phishing competition link silently swapped both. (#2866)
    for url in (
        "https://code4rena.com.evil.io/x",
        "https://notcantina.xyz/x",
        "https://fake-code4rena.com/x",
        "https://cantina.xyz.attacker.net/comp",
        "https://immunefi.com.co/bug-bounty/foo",
        "sherlock.xyz.evil.example/contests/1",
    ):
        assert detect_platform(url) == "", url


def test_detect_platform_still_matches_subdomains_port_and_root_dot() -> None:
    # The boundary match must not lose the legitimate hits: a subdomain of a
    # known host, an explicit :port, and a trailing FQDN root dot. (#2866)
    cases = {
        "https://audits.sherlock.xyz/contests/123": "sherlock",
        "https://www.code4rena.com/audits/x": "code4rena",
        "https://cantina.xyz:443/competitions/x": "cantina",
        "https://code4rena.com./audits/x": "code4rena",
        "https://user:pw@cantina.xyz/competitions/x": "cantina",
        "cantina.xyz?ref=x": "cantina",
    }
    for url, expected in cases.items():
        assert detect_platform(url) == expected, url


def test_record_platform_not_inherited_by_lookalike_link() -> None:
    # End-to-end: a lookalike host must leave scope.source.platform empty rather
    # than back-fill engagement.platform with the impersonated platform. (#2866)
    s = record_engagement_source({}, "https://cantina.xyz.attacker.net/comp")
    assert s["source"]["platform"] == ""
    assert "engagement" not in s


# ── regression: non-destructive source merge (#2869) ────────────────────────


def test_record_second_call_keeps_competition_url() -> None:
    # The documented two-step flow — record the competition link, then record the
    # repo link once resolved from that page — replaced scope["source"] wholesale
    # on step two, erasing competitionUrl/platform so the provenance of how the
    # target was found vanished from scope.json. (#2869)
    step1 = run_engagement_source({}, "https://cantina.xyz/competitions/abc", "")
    step2 = run_engagement_source(step1, "", "https://github.com/O/R")
    assert step2["source"] == {
        "competitionUrl": "https://cantina.xyz/competitions/abc",
        "platform": "cantina",
        "repositoryUrl": "https://github.com/O/R",
    }
    assert step2["engagement"]["platform"] == "cantina"
    assert step2["target"]["repository"] == "https://github.com/O/R"


def test_record_second_call_keeps_repo_url() -> None:
    # The mirror case: repo link first, competition link once known. (#2869)
    step1 = run_engagement_source({}, "", "git@github.com:O/R.git")
    step2 = run_engagement_source(step1, "https://code4rena.com/audits/x", "")
    assert step2["source"]["repositoryUrl"] == "https://github.com/O/R"
    assert step2["source"]["platform"] == "code4rena"


def test_record_new_competition_url_replaces_stale_platform() -> None:
    # platform is derived from competitionUrl, so the two stay in lockstep: a
    # *new* competition link must never inherit the previous link's slug. (#2869)
    step1 = record_engagement_source({}, "https://cantina.xyz/competitions/abc")
    step2 = record_engagement_source(step1, "https://selfhosted.example/contest")
    assert step2["source"]["competitionUrl"] == "https://selfhosted.example/contest"
    assert step2["source"]["platform"] == ""


def test_record_tolerates_null_prior_source_fields() -> None:
    # A hand-edited scope.json can carry an explicit null: `get(k, "")` would
    # return None and leak it into the merged block, so read through the string
    # coercion instead. Malformed shapes degrade, never raise. (#2869)
    prior = {"source": {"competitionUrl": None, "platform": None, "repositoryUrl": 7}}
    s = record_engagement_source(prior, "", "https://github.com/O/R")
    assert s["source"] == {
        "competitionUrl": "",
        "platform": "",
        "repositoryUrl": "https://github.com/O/R",
    }
    # a non-dict prior source is replaced rather than merged
    s2 = record_engagement_source({"source": "nope"}, "https://sherlock.xyz/x")
    assert s2["source"]["platform"] == "sherlock"


# ── regression: genuinely non-destructive merge (#3092) ─────────────────────


def test_record_does_not_mutate_callers_nested_blocks() -> None:
    # The "non-destructive" copy was shallow: dict(scope) copied the top level
    # but engagement.platform / target.repository were written straight through
    # into the caller's own nested dicts, so a caller holding the pre-merge
    # scope saw it silently carry the merged values. (#3092)
    orig = {"engagement": {"client": "Acme"}, "target": {"commit": "abc"}}
    out = record_engagement_source(
        orig, "https://cantina.xyz/x", "https://github.com/O/R"
    )
    assert orig == {"engagement": {"client": "Acme"}, "target": {"commit": "abc"}}
    assert orig["engagement"] is not out["engagement"]
    assert orig["target"] is not out["target"]
    # the merged copy still carries the back-filled metadata
    assert out["engagement"] == {"client": "Acme", "platform": "cantina"}
    assert out["target"] == {"commit": "abc", "repository": "https://github.com/O/R"}


def test_record_leaves_caller_scope_without_source_key() -> None:
    # The docstring claimed the input dict is returned "mutated", yet dict(scope)
    # already prevented the caller from ever seeing the new "source" key. Pin the
    # contract that actually holds: the input is untouched, the return is new.
    # (#3092)
    orig: dict = {}
    out = record_engagement_source(orig, "https://code4rena.com/audits/x")
    assert orig == {}
    assert out is not orig
    assert out["source"]["platform"] == "code4rena"


# ── regression: platform table ordering (#3100) ─────────────────────────────


def test_platform_table_is_ordered_longest_first() -> None:
    # The table's comment asserted longest-first ordering but nothing enforced
    # it, and it had already drifted: ("audits.sherlock.xyz", "sherlock") sat
    # after the broader "sherlock.xyz" that suffix-matches it, so that entry was
    # unreachable. A later subdomain with a *different* slug placed after its
    # parent would silently never fire. (#3100)
    lengths = [len(needle) for needle, _ in _PLATFORM_HOSTS]
    assert lengths == sorted(lengths, reverse=True)
    # no entry may be unreachable: an earlier, broader needle that this one is a
    # subdomain of would always win the boundary-anchored match first.
    for i, (needle, _) in enumerate(_PLATFORM_HOSTS):
        for earlier, _slug in _PLATFORM_HOSTS[:i]:
            assert not needle.endswith("." + earlier), (
                f"{needle!r} is shadowed by the earlier {earlier!r}"
            )


def test_sherlock_subdomain_still_detected_without_its_own_entry() -> None:
    # Dropping the unreachable ("audits.sherlock.xyz", ...) row must not lose the
    # host: the boundary-anchored suffix match on "sherlock.xyz" covers it. (#3100)
    assert "audits.sherlock.xyz" not in {n for n, _ in _PLATFORM_HOSTS}
    assert detect_platform("https://audits.sherlock.xyz/contests/123") == "sherlock"


class TestCode4renaContestHost:
    """#3441 — `code423n4.com` was absent from `_PLATFORM_HOSTS`, so a C4
    engagement graded on the generic ladder and the whole C4 rubric never ran."""

    def test_the_contest_host_resolves(self):
        assert detect_platform(
            "https://code423n4.com/2021-09-defiprotocol-contest") == "code4rena"

    def test_the_current_host_still_resolves(self):
        assert detect_platform("https://code4rena.com/audits/x") == "code4rena"

    def test_a_lookalike_is_still_rejected(self):
        # The #2866 boundary match must survive.
        assert detect_platform("https://code423n4.com.evil.io/x") == ""

    def test_the_engagement_block_is_created(self):
        # `record_engagement_source` only back-fills on a truthy slug, so a
        # blank one did not merely leave `engagement.platform` empty -- it never
        # created the `engagement` block at all.
        scope = record_engagement_source(
            {}, "https://code423n4.com/2021-09-defiprotocol-contest", "")
        assert scope["source"]["platform"] == "code4rena"
        assert scope["engagement"]["platform"] == "code4rena"


class TestPlatformOverride:
    """#3441 — when host detection missed, the only recovery was hand-editing
    scope.json, and nothing in the run said to."""

    def test_an_override_wins_over_detection(self):
        src = build_engagement_source(
            "https://self-hosted.example/contest", "", "c4")
        assert src.platform == "code4rena"

    def test_aliases_are_accepted(self):
        assert normalise_platform("C4") == "code4rena"
        assert normalise_platform("code-4rena") == "code4rena"
        assert normalise_platform("Cyfrin") == "codehawks"

    def test_an_unknown_name_does_not_invent_a_slug(self):
        assert normalise_platform("not-a-platform") == ""
        assert build_engagement_source(
            "https://code423n4.com/x", "", "not-a-platform").platform == "code4rena"


class TestUnrecognisedOverrideIsNotDropped:
    """#3742 — the override exists for when detection misses, then was discarded.

    A real platform absent from `_PLATFORM_HOSTS` was named explicitly via
    ``--platform`` and `scope.source.platform` still came out ``""`` — the same
    artefact as never having been told, so p7 reported "scope.engagement.
    platform is empty" and blamed the operator for something they had done.
    """

    def test_an_unrecognised_override_is_recorded_when_nothing_was_detected(self):
        src = build_engagement_source("https://self-hosted.example/x", "", "acme")
        assert src.platform == "acme"

    def test_detection_still_wins_over_an_unrecognised_override(self):
        """A typo must not unset a slug the link already resolved correctly."""
        assert build_engagement_source(
            "https://code423n4.com/x", "", "cod4rena").platform == "code4rena"

    def test_a_recognised_override_still_wins_over_detection(self):
        assert build_engagement_source(
            "https://code423n4.com/x", "", "immunefi").platform == "immunefi"

    def test_the_recorded_token_is_slug_shaped(self):
        """It reaches scope.json, scope.md and the p7 limitation text."""
        recorded, recognised = platform_override("  Some Platform!!  ")
        assert recorded == "someplatform"
        assert recognised is False
        assert platform_override("") == ("", False)
        assert platform_override("c4") == ("code4rena", True)


class TestRemedy:
    """#3742 — r.xyz (Remedy, operated by Hexens) was not a known platform."""

    def test_the_host_is_detected(self):
        assert detect_platform(
            "https://r.xyz/bug-bounty/programs/bob") == "remedy"

    def test_a_lookalike_host_is_not(self):
        assert detect_platform("https://r.xyz.evil.io/bob") == ""
        assert detect_platform("https://notr.xyz/bob") == ""

    def test_the_names_are_accepted_as_an_override(self):
        assert normalise_platform("Remedy") == "remedy"
        assert normalise_platform("r.xyz".replace(".", "")) == "remedy"
        assert normalise_platform("hexens") == "remedy"

    def test_the_slug_reaches_a_real_p7_rubric(self):
        """A slug with no rubric behind it is the #3441 blank by another name."""
        from audit_core.phases.p7_severity_triage.automated_severity_prep import (
            _PLATFORM_ALIASES,
            _RUBRIC_NOTES,
            PLATFORM_RULES,
        )

        assert _PLATFORM_ALIASES["remedy"] == "remedy"
        assert "remedy" in PLATFORM_RULES
        assert "Remedy" in _RUBRIC_NOTES["remedy"]

    def test_it_is_a_public_program_so_the_nda_blocker_does_not_fire(self):
        from audit_core.phases.p0_scoping.rules_of_engagement import (
            _PUBLIC_PLATFORMS,
        )

        assert "remedy" in _PUBLIC_PLATFORMS
