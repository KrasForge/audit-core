"""Configurable disclosure / embargo policy (issue #1294).

The Phase 8.6 engine used to hardcode its embargo schedule, severity aliases
and safe-harbor handling in module constants. Those are *policy* decisions that
vary per engagement (bug bounty vs contest, platform norms, agreed windows), so
they now live in a ``disclosure-policy.{json,toml}`` file discovered at the repo
root — with built-in defaults that reproduce the previous behaviour exactly when
no file is present.

Precedence, low → high: built-in default → selected platform preset → policy
file → explicit overrides. Platform presets (Immunefi / Sherlock / Code4rena /
Cantina) encode the private-first vs contest posture and any per-platform window
tweaks; the top-level policy file always wins over its own platform preset.

A missing or malformed policy file is treated as "use defaults" (never an
error), matching :mod:`audit_core.config`.
"""

from __future__ import annotations

import json
import logging
import tomllib
from copy import deepcopy
from pathlib import Path

logger = logging.getLogger(__name__)

# Canonical severity tiers (matches p7 ``_VALID_SEVERITIES``).
_SEVERITIES = ("critical", "high", "medium", "low", "informational")

# Built-in default policy. Per doc 8.6 §6.3 the embargo SHORTENS with severity
# (Critical fastest, Informational non-sensitive → 0). These values reproduce
# the pre-config hardcoded tables, so behaviour is unchanged with no policy file.
DEFAULT_POLICY: dict = {
    "mode": "private-first",            # private-first | contest
    "platform": "",                     # immunefi | sherlock | code4rena | cantina | ""
    "embargoDays": {
        "critical": 3, "high": 30, "medium": 75, "low": 90, "informational": 0,
    },
    # Non-canonical severity spellings normalised before lookup.
    "severityAliases": {"info": "informational"},
    "safeHarbor": {
        "template": "",                 # boilerplate cited on private-live findings
        "contact": "",                  # first escalation contact
        "escalation": [],               # ordered escalation chain (#1246)
    },
    # Platform presets layered over the base policy when ``platform`` selects one.
    # Bounty platforms are private-first; contest platforms disclose via the
    # platform after judging (contest posture).
    "platforms": {
        "immunefi": {"mode": "private-first"},
        "sherlock": {"mode": "contest"},
        "code4rena": {"mode": "contest"},
        "cantina": {"mode": "contest"},
    },
}

# Common platform spellings normalised to a canonical preset key.
_PLATFORM_ALIASES = {
    "c4": "code4rena", "code4arena": "code4rena", "code-4-rena": "code4rena",
    "sherlock-audit": "sherlock", "immune-fi": "immunefi",
}

_VALID_MODES = ("private-first", "contest")

POLICY_NAMES = ("disclosure-policy.json", "disclosure-policy.toml")


def _norm_platform(value: object) -> str:
    name = str(value or "").strip().lower()
    return _PLATFORM_ALIASES.get(name, name)


def find_policy(start: Path, explicit: Path | None = None) -> Path | None:
    """Return the policy file to use, or ``None`` if there is no readable file.

    An explicit path (``--disclosure-policy``) wins; otherwise the first of
    ``disclosure-policy.json`` / ``disclosure-policy.toml`` in *start*.
    """
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for name in POLICY_NAMES:
        candidate = start / name
        if candidate.is_file():
            return candidate
    return None


def _read(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            if path.suffix == ".toml":
                data = tomllib.load(fh)
            else:
                data = json.load(fh)
    except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _deep_merge(base: dict, over: dict) -> dict:
    """Recursively merge *over* onto a copy of *base* (over wins)."""
    out = deepcopy(base)
    for key, value in (over or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = deepcopy(value)
    return out


def default_policy() -> dict:
    """A fresh copy of the built-in default policy (platform resolved)."""
    return load_disclosure_policy_data({})


def load_disclosure_policy_data(raw: dict, overrides: dict | None = None) -> dict:
    """Build an effective policy from an already-parsed *raw* mapping.

    Layers, low → high: default → selected platform preset → *raw* → *overrides*.
    The platform name is taken from overrides, then *raw*, then the default.
    """
    raw = raw if isinstance(raw, dict) else {}
    overrides = overrides or {}

    name = _norm_platform(
        overrides.get("platform")
        or raw.get("platform")
        or DEFAULT_POLICY["platform"]
    )
    raw_platforms = raw.get("platforms")
    presets: dict = dict(DEFAULT_POLICY.get("platforms") or {})
    if isinstance(raw_platforms, dict):
        presets.update(raw_platforms)
    preset = presets.get(name)
    preset = preset if isinstance(preset, dict) else {}

    policy = deepcopy(DEFAULT_POLICY)
    policy = _deep_merge(policy, preset)
    policy = _deep_merge(policy, raw)
    policy = _deep_merge(policy, overrides)
    policy["platform"] = name
    return policy


def load_disclosure_policy(
    start: Path, explicit: Path | None = None, overrides: dict | None = None,
) -> dict:
    """Discover, parse and resolve the disclosure policy for repo root *start*."""
    path = find_policy(start, explicit)
    raw = _read(path) if path is not None else {}
    return load_disclosure_policy_data(raw, overrides)


# ── typed accessors ──────────────────────────────────────────────────────


def normalize_severity(policy: dict, sev: str) -> str:
    """Canonicalise *sev*, falling back to ``medium`` for unknown tiers.

    An unrecognised, non-empty severity is *not* silently mapped to ``medium``:
    it's surfaced with a ``WARNING`` first (#1790), so a mis-spelled severity in
    the findings doesn't quietly inherit a medium-tier embargo. A blank / missing
    severity is the expected "unspecified" case and stays silent.
    """
    s = (sev or "").strip().lower()
    s = (policy.get("severityAliases") or {}).get(s, s)
    windows = policy.get("embargoDays") or {}
    if s in windows:
        return s
    if s:
        logger.warning(
            "disclosure policy: unknown severity %r -> defaulting to 'medium'; "
            "check for a mis-spelled severity or add it to "
            "embargoDays / severityAliases",
            sev,
        )
    return "medium"


def embargo_window(policy: dict, sev: str) -> int:
    """Base embargo window (days) for the canonical severity *sev*."""
    windows = policy.get("embargoDays") or {}
    try:
        return int(windows.get(sev, 0))
    except (TypeError, ValueError):
        return 0


def ceiling_window(policy: dict) -> int:
    """Longest per-severity window — the ceiling terms-scaling maps onto."""
    windows = policy.get("embargoDays") or {}
    values = [int(v) for v in windows.values() if isinstance(v, (int, float))]
    return max(values) if values else 0


def disclosure_mode(policy: dict) -> str:
    """Resolved posture: ``private-first`` (bounty) or ``contest``."""
    mode = str(policy.get("mode", "")).strip().lower()
    return mode if mode in _VALID_MODES else "private-first"


def platform(policy: dict) -> str:
    return _norm_platform(policy.get("platform"))


def safe_harbor_template(policy: dict) -> str:
    sh = policy.get("safeHarbor") or {}
    return str(sh.get("template") or "").strip()


def escalation_chain(policy: dict) -> list[str]:
    """Ordered escalation contacts (contact first, then the chain)."""
    sh = policy.get("safeHarbor") or {}
    chain: list[str] = []
    contact = str(sh.get("contact") or "").strip()
    if contact:
        chain.append(contact)
    for item in sh.get("escalation") or []:
        text = str(item or "").strip()
        if text and text not in chain:
            chain.append(text)
    return chain
