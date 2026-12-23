"""Guard the `mcp` self-bootstrap in `.mcp.json` and the SessionStart hook.

Both ran `python3 -c 'import mcp'` as their "is the dependency installed?"
probe. That import succeeds on every major version of the SDK, but the module
`mcp_server.py` imports at module scope does not exist in every one: 2.x removed
`mcp.server.fastmcp`, and 1.x never had `mcp.server.mcpserver`. With the wrong
major installed the probe passed, nothing was reinstalled, and the server died
on its first import with CONNECTION_CLOSED.

So: the probe must import the module the server actually imports, and every
fallback `pip install 'mcp…'` must carry the same specifier as pyproject.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _pyproject_mcp_spec() -> str:
    deps = tomllib.loads((_ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    (spec,) = [d for d in deps if re.match(r"mcp\b", d)]
    return spec


def _server_sdk_import() -> str:
    """The module mcp_server.py imports the server class from, read from the source."""
    src = (_ROOT / "src" / "audit_core" / "mcp_server.py").read_text()
    m = re.search(r"^from (mcp\.[\w.]+) import .*\bMCPServer\b", src, re.M)
    assert m, "mcp_server.py no longer imports MCPServer; update this guard"
    return m.group(1)


def _bootstrap_commands() -> dict[str, str]:
    mcp_json = json.loads((_ROOT / ".mcp.json").read_text())
    settings = json.loads((_ROOT / ".claude" / "settings.json").read_text())
    hooks = [h["command"] for entry in settings["hooks"]["SessionStart"] for h in entry["hooks"]]
    (hook,) = [c for c in hooks if "pip install" in c and "mcp" in c]
    return {
        ".mcp.json audit-core": " ".join(mcp_json["mcpServers"]["audit-core"]["args"]),
        ".claude/settings.json SessionStart": hook,
    }


def test_bootstrap_probes_the_module_the_server_imports():
    module = _server_sdk_import()
    for where, cmd in _bootstrap_commands().items():
        probe = re.search(r"python3 -c '([^']*)'", cmd)
        assert probe, f"{where}: no `python3 -c '...'` import probe found"
        assert re.search(rf"\bimport {re.escape(module)}\b", probe.group(1)), (
            f"{where} probes {probe.group(1)!r}, which succeeds on an `mcp` "
            f"that lacks `{module}` — probe `{module}` itself"
        )


def test_bootstrap_fallback_pin_matches_pyproject():
    spec = _pyproject_mcp_spec()
    for where, cmd in _bootstrap_commands().items():
        pins = re.findall(r"pip install [^;|]*?'(mcp[^']*)'", cmd)
        assert pins, f"{where}: no quoted `pip install 'mcp…'` fallback found"
        for pin in pins:
            assert pin.replace(" ", "") == spec.replace(" ", ""), (
                f"{where} falls back to {pin!r} but pyproject.toml requires {spec!r}"
            )
