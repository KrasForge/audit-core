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

from audit_core.models import EngagementSource
from audit_core.redact import redact
from audit_core.runner import log

PHASE = "0.0"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── platform detection ──────────────────────────────────────────────────────
# host → platform slug, matched on a host-label boundary (see detect_platform).
# The slug is what lands in scope.source.platform / scope.engagement.platform.
#
# Longest-first ordering is *enforced* by the sort below rather than asserted by
# a comment over a hand-ordered literal. The hand-ordering had already drifted:
# ``audits.sherlock.xyz`` sat after the broader ``sherlock.xyz`` that suffix-
# matches it, so that entry could never be reached. Harmless while both map to
# the same slug, but a future subdomain with a *different* slug placed after its
# parent would silently never fire — and the slug picks the p7 severity rubric
# and the p8 disclosure policy. The redundant ``audits.sherlock.xyz`` entry is
# dropped outright: the boundary-anchored suffix match already covers it.
# (#3100)
_PLATFORM_HOSTS: tuple[tuple[str, str], ...] = tuple(
    sorted(
        (
            ("codehawks.cyfrin.io", "codehawks"),
            ("codehawks.com", "codehawks"),
            ("cantina.xyz", "cantina"),
            ("code4rena.com", "code4rena"),
            # Code4rena's contest pages -- every contest of the 2021-2023 era,
            # and the host C4 still redirects from -- live on `code423n4.com`.
            # Its absence made `detect_platform` return "" for a C4 engagement,
            # which is not a cosmetic blank: the slug picks the p7 severity
            # rubric, so `_rubric_code4rena` never ran and the final grades came
            # out on audit-core's internal ladder, reporting 9 Critical and 7
            # Low -- two tiers Code4rena does not have. (#3441)
            ("code423n4.com", "code4rena"),
            ("sherlock.xyz", "sherlock"),
            ("immunefi.com", "immunefi"),
            ("hackenproof.com", "hackenproof"),
            ("hats.finance", "hats"),
            ("secure3.io", "secure3"),
        ),
        key=lambda entry: len(entry[0]),
        reverse=True,
    )
)


def _as_str(value: object) -> str:
    """Coerce an untrusted value to a stripped str — ``""`` for non-strings."""
    return value.strip() if isinstance(value, str) else ""


def _authority_and_path(url: str) -> tuple[str, str]:
    """``(authority, path)`` of *url*, scheme optional; query/fragment dropped."""
    rest = url.split("://", 1)[1] if "://" in url else url
    rest = re.split(r"[?#]", rest, maxsplit=1)[0]
    authority, sep, path = rest.partition("/")
    return authority, sep + path


def _host_of(url: str) -> str:
    """Lowercased bare host of ``url`` — no user-info, no port, no path.

    Isolated from :func:`detect_platform` so the platform match runs against a
    real host string rather than the whole URL (#2866).
    """
    # Split the authority by hand rather than through ``urlparse``: the caller
    # hands in the *redacted* URL, and ``redact`` turns ``https://tok@host/``
    # into ``https://[REDACTED]@host/``, whose bracketed user-info makes
    # ``urlparse`` raise ``ValueError`` (it reads ``[…]`` as an IPv6 literal).
    # A competition or repo link carrying a credential crashed the whole
    # engagement_source step instead of being recorded scrubbed.
    host = _authority_and_path(url)[0].lower()
    host = host.rsplit("@", 1)[-1]  # drop any user-info prefix
    if host.startswith("["):
        host = host.partition("]")[0].lstrip("[")  # IPv6 literal
    elif ":" in host:
        host = host.split(":", 1)[0]  # drop the :port
    return host.strip().rstrip(".")  # tolerate a trailing FQDN root dot


def detect_platform(url: str) -> str:
    """Best-effort bug-bounty platform slug from a competition URL's host.

    Returns ``""`` when the host matches no known platform (a self-hosted or
    unrecognised page is fine — the URL is still recorded verbatim).
    """
    url = _as_str(url)
    if not url:
        return ""
    host = _host_of(url)
    for needle, slug in _PLATFORM_HOSTS:
        # Match on a host-label boundary, not a bare substring: the old
        # ``needle in host`` test classified any lookalike domain that merely
        # *contained* a platform host as that platform — ``code4rena.com.evil.io``
        # and ``notcantina.xyz`` both scored a platform slug. That slug picks the
        # p7 severity rubric and the p8 disclosure policy, so a typosquatted
        # competition link silently swapped both. ``endswith("." + needle)``
        # still lets ``audits.sherlock.xyz`` hit the ``sherlock.xyz`` entry.
        # (#2866)
        if host == needle or host.endswith("." + needle):
            return slug
    return ""


# ── GitHub URL normalisation ────────────────────────────────────────────────
# The repo reference is parsed host-first, the way ``detect_platform`` already
# is (#2866). A bare ``github\.com[:/]+owner/repo`` search used to match the
# substring anywhere in the URL, so ``https://notgithub.com/evil/repo`` and
# ``https://evil.io/github.com/a/b`` were both rewritten to a *real* GitHub repo
# — a different repository than the one handed in — and recorded as
# ``source.repositoryUrl`` / ``target.repository`` for every later phase.
_GITHUB_HOSTS = frozenset({"github.com", "www.github.com"})
#: scp-style ssh: ``git@github.com:owner/repo.git`` (no scheme, ``:`` path).
_SCP_RE = re.compile(r"^[\w.-]+@(?P<host>[^:/]+):(?P<path>.*)$")
_SEGMENT_RE = re.compile(r"^[\w.-]+$")


def _github_owner_repo(url: str) -> tuple[str, str] | None:
    """``(owner, repo)`` when *url*'s HOST is GitHub, else ``None``."""
    scp = _SCP_RE.match(url)
    if scp and "://" not in url:
        host, path = scp.group("host"), scp.group("path")
    else:
        host, path = _host_of(url), _authority_and_path(url)[1]
    if host.lower() not in _GITHUB_HOSTS:
        return None
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not (_SEGMENT_RE.match(owner) and _SEGMENT_RE.match(repo)):
        return None
    return owner, repo


def normalize_repo_url(url: str) -> str:
    """Canonicalise a GitHub repo reference to ``https://github.com/owner/repo``.

    Accepts https, ssh (``git@github.com:owner/repo.git`` and
    ``ssh://git@github.com/…``) and tree/blob deep links; strips embedded
    credentials and the ``.git`` suffix. A non-GitHub URL — including one that
    merely *contains* ``github.com`` outside its host — is returned
    redacted-but-unchanged (still a usable source pointer); an empty input
    yields ``""``.
    """
    url = _as_str(url)
    if not url:
        return ""
    url = redact(url)  # scrub any https://token@… credentials first
    hit = _github_owner_repo(url)
    if hit:
        owner, repo = hit
        return f"https://github.com/{owner}/{repo}"
    return url.rstrip("/")


#: Names a caller may pass to ``--platform``, mapped to the slug the p7 rubric
#: engine keys on. Mirrors p7's own ``_PLATFORM_ALIASES`` so ``c4`` works in
#: both places. (#3441)
PLATFORM_ALIASES: dict[str, str] = {
    "code4rena": "code4rena", "c4": "code4rena", "code423n4": "code4rena",
    "cantina": "cantina",
    "codehawks": "codehawks", "cyfrin": "codehawks",
    "sherlock": "sherlock",
    "immunefi": "immunefi",
    "hackenproof": "hackenproof",
    "hats": "hats",
    "secure3": "secure3",
    "private": "private",
}


def normalise_platform(raw: str) -> str:
    """A caller-supplied platform name as a rubric slug, or ``""``. (#3441)"""
    key = _as_str(raw).lower().replace(" ", "").replace("-", "")
    return PLATFORM_ALIASES.get(key, "")


def build_engagement_source(
    competition_url: str, repo_url: str = "", platform: str = "",
) -> EngagementSource:
    """Build the ``EngagementSource`` model from the two links.

    ``competition_url`` is the entry point (recorded verbatim, credentials
    scrubbed); ``repo_url`` is optional ("if available") and canonicalised.
    ``platform`` overrides host detection: when detection misses there was no
    way to set the slug at all short of hand-editing scope.json, and nothing in
    the run said to -- p7 logged `platform ''` at INFO and graded every finding
    against no rubric anyway. (#3441)
    """
    comp = redact(_as_str(competition_url))
    override = normalise_platform(platform)
    return EngagementSource(
        competitionUrl=comp,
        platform=override or detect_platform(comp),
        repositoryUrl=normalize_repo_url(repo_url),
    )


def record_engagement_source(
    scope: dict | None, competition_url: str, repo_url: str = "",
    platform: str = "",
) -> dict:
    """Merge a ``source`` block into a (possibly empty) scope dict.

    Non-destructive: merges into ``scope["source"]`` field-by-field and
    back-fills ``engagement.platform`` / ``target.repository`` only when those
    are empty, so running this before *or* after ``scope_recon`` never clobbers
    repo-derived metadata. Returns a *new* dict — the caller's ``scope``, down
    to its nested ``engagement`` / ``target`` blocks, is left untouched.
    """
    scope = dict(scope) if isinstance(scope, dict) else {}
    src = build_engagement_source(competition_url, repo_url, platform)

    # Merge the source block field-by-field rather than replacing it wholesale.
    # The documented two-step workflow — record the competition link first, then
    # record the repo link once the agent has resolved it from that page — used
    # to erase competitionUrl/platform on step two, because that call supplies
    # only a repo URL. The provenance of *how* the target was found was then
    # gone from scope.json for intake, scope_recon and every later phase. An
    # explicit ``null`` in a hand-edited block is not an absent key, so read the
    # prior values through ``_as_str`` rather than ``get(k, "")``. (#2869)
    prior = scope.get("source")
    prior = prior if isinstance(prior, dict) else {}
    if src.competitionUrl:
        # ``platform`` is derived from ``competitionUrl`` — keep the pair in
        # lockstep so a new (unrecognised) competition link never inherits the
        # previous link's slug.
        competition, platform = src.competitionUrl, src.platform
    else:
        competition = _as_str(prior.get("competitionUrl"))
        platform = _as_str(prior.get("platform"))
    repository = src.repositoryUrl or _as_str(prior.get("repositoryUrl"))
    scope["source"] = {
        "competitionUrl": competition,
        "platform": platform,
        "repositoryUrl": repository,
    }

    # Reflect the platform into engagement meta when it isn't already set.
    # Copy the nested block before writing into it: ``dict(scope)`` above is
    # shallow, so this used to reach straight through into the *caller's* own
    # engagement dict and mutate it in place — a "non-destructive" merge that
    # silently edited its input, leaving a caller that held the pre-merge scope
    # (to diff what this step changed, or to re-record from a clean baseline)
    # already carrying the new values. (#3092)
    eng = scope.get("engagement")
    eng = dict(eng) if isinstance(eng, dict) else {}
    if platform and not _as_str(eng.get("platform")):
        eng["platform"] = platform
    if eng:
        scope["engagement"] = eng

    # Back-fill the target repository from the resolved link when absent.
    if repository:
        tgt = scope.get("target")
        tgt = dict(tgt) if isinstance(tgt, dict) else {}  # copy, don't mutate (#3092)
        if not _as_str(tgt.get("repository")):
            tgt["repository"] = repository
        scope["target"] = tgt

    return scope


def run_engagement_source(
    scope: dict | None,
    competition_url: str,
    repo_url: str = "",
    *,
    platform: str = "",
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
    _log("recording engagement source (bounty competition link and repo link)")
    merged = record_engagement_source(
        scope, competition_url, repo_url, platform)
    source = merged.get("source", {})
    _log(
        f"competition={source.get('competitionUrl') or '(none)'} "
        f"platform={source.get('platform') or '(unknown)'} "
        f"repo={source.get('repositoryUrl') or '(not yet available)'}"
    )
    return merged
