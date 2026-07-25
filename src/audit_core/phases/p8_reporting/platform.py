"""Phase 8 — one source of truth for the engagement platform and its template.

8A, 8B and 8C each resolved ``scope["engagement"]["platform"]`` themselves, and
8A carried ``_PLATFORM_TEMPLATES`` while 8C carried a byte-identical
``_PLATFORM_FORMATS``. Two consequences, both real:

* #1781 added an ``_engagement()`` guard so a truthy *non-dict* ``engagement``
  (a ``scope.json`` written with a bare platform string) degrades instead of
  raising — but only in 8A. 8B's ``check_platform_compliance`` and 8C's
  ``apply_platform_format`` kept the raw
  ``(scope.get("engagement") or {}).get("platform")`` and hard-crashed on the
  same input, *after* 8A had already succeeded. (#2195)
* Two copies of the same table are two things to update when a platform is
  added, which is how 8B's requirements came to lag 8A's templates. (#2204)

Everything platform-shaped in phase 8 resolves through this module.
"""

from __future__ import annotations

# Report format / template per platform. 8A selects it, 8C records it; they are
# the same table and must stay that way. Cantina / CodeHawks / Hats each have
# their own report format, not C4's. (#1209)
PLATFORM_TEMPLATES: dict[str, str] = {
    "code4rena": "markdown-c4",
    "c4": "markdown-c4",
    "cantina": "markdown-cantina",
    "codehawks": "markdown-codehawks",
    "hats": "markdown-hats",
    "sherlock": "markdown-sherlock",
    "immunefi": "impact-first-immunefi",
    "private": "pdf-private",
}

DEFAULT_TEMPLATE = "markdown-generic"


def engagement(scope: dict) -> dict:
    """``scope['engagement']`` as a dict, or ``{}``.

    A truthy non-dict ``engagement`` (e.g. ``{"engagement": "code4rena"}``)
    makes ``(scope.get("engagement") or {}).get(...)`` raise; guard it the same
    way the ``target`` handling already does. (#1781)
    """
    if not isinstance(scope, dict):
        return {}
    eng = scope.get("engagement")
    return eng if isinstance(eng, dict) else {}


def resolve_platform(scope: dict) -> str:
    """The engagement's platform, normalised to lowercase; ``""`` when unknown.

    ``scope["engagement"]["platform"]`` is the declared home; the top-level
    ``scope["platform"]`` read is a defensive fallback only.
    """
    if not isinstance(scope, dict):
        return ""
    raw = engagement(scope).get("platform") or scope.get("platform") or ""
    return str(raw).lower().strip()


def resolve_template(scope: dict) -> tuple[str, str]:
    """``(platform, template)`` for *scope*, falling back to the generic one."""
    platform = resolve_platform(scope)
    return platform, PLATFORM_TEMPLATES.get(platform, DEFAULT_TEMPLATE)


def is_known_platform(platform: str) -> bool:
    """Whether 8A recognises *platform* (i.e. it has its own report template)."""
    return (platform or "").lower().strip() in PLATFORM_TEMPLATES
