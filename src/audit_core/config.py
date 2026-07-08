"""Project configuration via ``.audit-core.toml``.

Removes repetitive flags for per-project defaults. Precedence is always
**CLI flag > config file > built-in default**. Loaded from the repo root with
the stdlib ``tomllib`` (3.11+, no new dependency). All keys are optional; a
missing or malformed file is treated as an empty config (never an error).

Recognized keys::

    output-dir = "audit-output"          # default output directory

    [coverage]
    low-branch = 40.0                    # branch-coverage threshold (%)

    [tools]
    allow = ["slither", "aderyn"]        # only run these external tools
    deny  = ["mythril"]                  # never run these external tools
"""

from __future__ import annotations

import tomllib
from pathlib import Path

CONFIG_NAME = ".audit-core.toml"


def find_config(start: Path, explicit: Path | None = None) -> Path | None:
    """Return the config path to use, or ``None`` if there is no readable file.

    An explicit path (``--config``) wins; otherwise ``.audit-core.toml`` in
    *start* (the repo root / working directory).
    """
    if explicit is not None:
        return explicit if explicit.is_file() else None
    candidate = start / CONFIG_NAME
    return candidate if candidate.is_file() else None


def load_config(start: Path, explicit: Path | None = None) -> dict:
    """Load and parse the config, returning ``{}`` if absent or malformed."""
    path = find_config(start, explicit)
    if path is None:
        return {}
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def resolve(cli_value: object, config_value: object, default: object) -> object:
    """Apply the precedence CLI flag > config file > built-in default.

    A ``None`` value means "not provided" at that layer.
    """
    if cli_value is not None:
        return cli_value
    if config_value is not None:
        return config_value
    return default


# ── typed accessors ──────────────────────────────────────────────────────


def output_dir(config: dict) -> str | None:
    value = config.get("output-dir")
    return value if isinstance(value, str) and value else None


def coverage_threshold(config: dict, key: str = "low-branch") -> float | None:
    coverage = config.get("coverage")
    if isinstance(coverage, dict) and isinstance(coverage.get(key), (int, float)):
        return float(coverage[key])
    return None


def tool_allow(config: dict) -> list[str]:
    tools = config.get("tools")
    allow = tools.get("allow") if isinstance(tools, dict) else None
    return [str(x) for x in allow] if isinstance(allow, list) else []


def tool_deny(config: dict) -> list[str]:
    tools = config.get("tools")
    deny = tools.get("deny") if isinstance(tools, dict) else None
    return [str(x) for x in deny] if isinstance(deny, list) else []


def tool_enabled(config: dict, name: str) -> bool:
    """Whether external tool *name* may run under the config's allow/deny lists.

    Deny always wins; a non-empty allow-list restricts to its members.
    """
    if name in tool_deny(config):
        return False
    allow = tool_allow(config)
    return name in allow if allow else True
