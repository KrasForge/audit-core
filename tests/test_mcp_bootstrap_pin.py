"""The MCP-server bootstrap commands must agree with ``pyproject.toml``.

``pyproject.toml`` caps ``mcp`` below 2.0 because 2.0 removed
``mcp.server.fastmcp``, which ``mcp_server.py`` imports at module scope. The
two bootstrap commands (the ``.mcp.json`` server prelude and the SessionStart
hook in ``.claude/settings.json``) carry their own copy of that requirement,
and they drifted: both probed ``import mcp`` — which succeeds on 2.x, so the
install step was skipped and the server died at startup — and the fallback
installed an unbounded ``mcp>=1.0.0`` that would pull 2.x anyway. This pins
both the probe and the fallback spec to the source of truth.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _mcp_requirement() -> str:
    deps = tomllib.loads((_ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    (req,) = [d for d in deps if re.match(r"mcp\b", d)]
    return req.replace(" ", "")


def _bootstrap_commands() -> dict[str, str]:
    mcp_json = json.loads((_ROOT / ".mcp.json").read_text())
    settings = json.loads((_ROOT / ".claude" / "settings.json").read_text())
    hooks = [h["command"] for entry in settings["hooks"]["SessionStart"]
             for h in entry["hooks"] if "mcp" in h.get("command", "")]
    assert hooks, "no SessionStart hook bootstraps mcp"
    return {
        ".mcp.json": " ".join(mcp_json["mcpServers"]["audit-core"]["args"]),
        **{f".claude/settings.json hook {i}": c for i, c in enumerate(hooks)},
    }


def test_bootstrap_fallback_installs_the_pyproject_requirement() -> None:
    req = _mcp_requirement()
    for where, cmd in _bootstrap_commands().items():
        specs = [s.replace(" ", "") for s in re.findall(r"'(mcp[<>=!~][^']*)'", cmd)]
        assert specs, f"{where}: no quoted mcp install spec in {cmd!r}"
        assert all(s == req for s in specs), (
            f"{where} installs {specs}, but pyproject.toml requires {req!r}")


def test_bootstrap_probe_checks_the_module_the_server_imports() -> None:
    server = (_ROOT / "src" / "audit_core" / "mcp_server.py").read_text()
    m = re.search(r"^from (mcp\.[\w.]+) import", server, re.M)
    assert m, "mcp_server.py no longer imports from an mcp submodule"
    module = m.group(1)
    for where, cmd in _bootstrap_commands().items():
        probe = re.search(r"python3 -c '(import [^']*)'", cmd)
        assert probe, f"{where}: no import probe in {cmd!r}"
        assert module in probe.group(1), (
            f"{where} probes {probe.group(1)!r}, but the server imports "
            f"{module!r}; a probe that passes while that import fails skips "
            f"the install and leaves the server unable to start")
