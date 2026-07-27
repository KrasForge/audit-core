"""Every shipped semgrep rule file must actually load in semgrep.

The existing per-ruleset tests assert the *text* of the rule YAML — that a
given pattern string is present. That is not the same as the rule being
loadable, and the difference is not academic: several rules shipped with
patterns semgrep cannot parse for Solidity (a `...` modifier slot on a
function, `$...ARGS`, `$T.call{...}(...)`, a bare `field: value`, a state
variable declaration). semgrep rejects the *whole file* when any one rule in it
fails to parse, so a single bad pattern silently zeroed an entire category —
`access-control`, `accounting`, `dos-griefing` and `mev-ordering` all
contributed nothing to a real audit while still being counted as runs.

This test closes that gap by asking semgrep itself. It is skipped when the
binary is absent (CI, or a machine without it), exactly like the other
binary-gated tests.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from shutil import which

import pytest

from audit_core.runner import semgrep_env

_RULES_DIR = Path(__file__).resolve().parents[1] / "semgrep-rules" / "solidity"
_RULE_FILES = sorted(_RULES_DIR.rglob("*.yaml"))


def _rule_ids() -> list[str]:
    return [str(p.relative_to(_RULES_DIR)) for p in _RULE_FILES]


@pytest.mark.skipif(which("semgrep") is None, reason="semgrep not installed")
@pytest.mark.parametrize("rule_file", _RULE_FILES, ids=_rule_ids())
def test_rule_file_loads_in_semgrep(rule_file: Path) -> None:
    env = {**semgrep_env()}
    proc = subprocess.run(
        ["semgrep", "--validate", "--config", str(rule_file)],
        capture_output=True, text=True, timeout=300,
        env={**__import__("os").environ, **env},
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    assert "Configuration is valid" in combined, (
        f"{rule_file.relative_to(_RULES_DIR)} does not load:\n{combined[:1200]}"
    )


def test_rules_directory_is_not_empty() -> None:
    assert _RULE_FILES, "no semgrep rule files found — packaging regression"
