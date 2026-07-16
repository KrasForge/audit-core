"""
Phase 0.0 — Engagement Source (bounty competition → GitHub repo link)

The entry point of an audit. Many engagements begin from a bug-bounty / contest
*competition page* (Cantina, Code4rena, Sherlock, Immunefi, CodeHawks) rather
than a repository already in hand. This step records that competition link and,
once resolved, the GitHub repository it points at — merging both into
``scope.json`` as a ``source`` block so the rest of the pipeline carries the
provenance of *how* the target was found.

Design note: the framework makes no network calls. The agent driving the
pipeline fetches the competition page (via the fetch / web-search MCP tools) and
hands the resolved repo URL to this step. Detecting the platform from the URL
host is the only automated inference here — everything else is recording what the
agent already discovered.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from audit_core.models import EngagementSource
from audit_core.redact import redact
from audit_core.runner import log

PHASE = "0.0"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── platform detection ──────────────────────────────────────────────────────
# host substring → platform slug. Ordered longest-first so a more specific host
# (codehawks.cyfrin.io) matches before a broader one. The slug is what lands in
# scope.source.platform / scope.engagement.platform.
_PLATFORM_HOSTS: tuple[tuple[str, str], ...] = (
    ("codehawks.cyfrin.io", "codehawks"),
    ("codehawks.com", "codehawks"),
    ("cantina.xyz", "cantina"),
    ("code4rena.com", "code4rena"),
    ("sherlock.xyz", "sherlock"),
    ("audits.sherlock.xyz", "sherlock"),
    ("immunefi.com", "immunefi"),
    ("hackenproof.com", "hackenproof"),
    ("hats.finance", "hats"),
    ("secure3.io", "secure3"),
)


def _as_str(value: object) -> str:
    """Coerce an untrusted value to a stripped str — ``""`` for non-strings."""
    return value.strip() if isinstance(value, str) else ""


def detect_platform(url: str) -> str:
    """Best-effort bug-bounty platform slug from a competition URL's host.

    Returns ``""`` when the host matches no known platform (a self-hosted or
    unrecognised page is fine — the URL is still recorded verbatim).
    """
    url = _as_str(url)
    if not url:
        return ""
    host = (urlparse(url).netloc or "").lower()
    if not host:
        # Bare host with no scheme (``cantina.xyz/...``) — urlparse puts it in
        # the path, so fall back to matching the raw string.
        host = url.lower()
    host = host.split("@")[-1]  # drop any user-info prefix
    for needle, slug in _PLATFORM_HOSTS:
        if needle in host:
            return slug
    return ""


# ── GitHub URL normalisation ────────────────────────────────────────────────
_GITHUB_RE = re.compile(
    r"github\.com[:/]+([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$",
    re.IGNORECASE,
)


def normalize_repo_url(url: str) -> str:
    """Canonicalise a GitHub repo reference to ``https://github.com/owner/repo``.

    Accepts https, ssh (``git@github.com:owner/repo.git``) and tree/blob deep
    links; strips embedded credentials and the ``.git`` suffix. A non-GitHub URL
    is returned redacted-but-unchanged (still a usable source pointer); an empty
    input yields ``""``.
    """
    url = _as_str(url)
    if not url:
        return ""
    url = redact(url)  # scrub any https://token@… credentials first
    m = _GITHUB_RE.search(url)
    if m:
        owner, repo = m.group(1), m.group(2)
        return f"https://github.com/{owner}/{repo}"
    return url.rstrip("/")


def build_engagement_source(
    competition_url: str, repo_url: str = "",
) -> EngagementSource:
    """Build the ``EngagementSource`` model from the two links.

    ``competition_url`` is the entry point (recorded verbatim, credentials
    scrubbed); ``repo_url`` is optional ("if available") and canonicalised.
    """
    comp = redact(_as_str(competition_url))
    return EngagementSource(
        competitionUrl=comp,
        platform=detect_platform(comp),
        repositoryUrl=normalize_repo_url(repo_url),
    )


def record_engagement_source(
    scope: dict | None, competition_url: str, repo_url: str = "",
) -> dict:
    """Merge a ``source`` block into a (possibly empty) scope dict.

    Non-destructive: writes ``scope["source"]`` and back-fills
    ``engagement.platform`` / ``target.repository`` only when those are empty, so
    running this before *or* after ``scope_recon`` never clobbers repo-derived
    metadata. Returns the same (mutated) dict for convenience.
    """
    scope = dict(scope) if isinstance(scope, dict) else {}
    src = build_engagement_source(competition_url, repo_url)

    scope["source"] = {
        "competitionUrl": src.competitionUrl,
        "platform": src.platform,
        "repositoryUrl": src.repositoryUrl,
    }

    # Reflect the platform into engagement meta when it isn't already set.
    eng = scope.get("engagement")
    if not isinstance(eng, dict):
        eng = {}
    if src.platform and not _as_str(eng.get("platform")):
        eng["platform"] = src.platform
    if eng:
        scope["engagement"] = eng

    # Back-fill the target repository from the resolved link when absent.
    if src.repositoryUrl:
        tgt = scope.get("target")
        if not isinstance(tgt, dict):
            tgt = {}
        if not _as_str(tgt.get("repository")):
            tgt["repository"] = src.repositoryUrl
        scope["target"] = tgt

    return scope


def run_engagement_source(
    scope: dict | None,
    competition_url: str,
    repo_url: str = "",
    *,
    output_dir: Path | None = None,
) -> dict:
    """Phase 0.0 entry point — record the engagement source into ``scope``.

    Accepts any of the three invocation shapes — a competition link, a repo
    link, or both — but requires at least one (``ValueError`` otherwise).

    ``output_dir`` is accepted for signature parity with the sibling p0
    ``run_*`` entrypoints (the caller persists ``scope.json`` into it); this
    function computes the merged dict in memory and writes nothing.
    """
    if not _as_str(competition_url) and not _as_str(repo_url):
        raise ValueError(
            "engagement_source needs at least a competition URL or a repo URL",
        )
    _log("recording engagement source (bounty competition → repo link)")
    merged = record_engagement_source(scope, competition_url, repo_url)
    source = merged.get("source", {})
    _log(
        f"competition={source.get('competitionUrl') or '(none)'} "
        f"platform={source.get('platform') or '(unknown)'} "
        f"repo={source.get('repositoryUrl') or '(not yet available)'}"
    )
    return merged
