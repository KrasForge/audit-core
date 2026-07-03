"""Tests for Phase 1.1 — Environment Setup."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import Environment
from audit_core.phases.p1_fingerprinting.environment_setup import (
    detect_framework,
    run_environment_setup,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_detect_foundry(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    assert detect_framework(tmp_path, "") == "foundry"


def test_detect_hardhat(tmp_path: Path) -> None:
    (tmp_path / "hardhat.config.ts").write_text("")
    assert detect_framework(tmp_path, "") == "hardhat"


def test_detect_mixed(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    (tmp_path / "hardhat.config.js").write_text("")
    assert detect_framework(tmp_path, "") == "mixed"


def test_detect_unknown_falls_back_to_scope(tmp_path: Path) -> None:
    assert detect_framework(tmp_path, "foundry") == "foundry"


def test_detect_unknown(tmp_path: Path) -> None:
    assert detect_framework(tmp_path, "") == "unknown"


def test_environment_to_dict() -> None:
    env = Environment(framework="foundry", buildSuccess=True)
    d = env.to_dict()
    assert d["framework"] == "foundry"
    assert d["buildSuccess"] is True
    assert isinstance(d["optimizer"], dict)


def test_unknown_framework_returns_early(tmp_path: Path) -> None:
    env = run_environment_setup(tmp_path, {}, {})
    assert env.framework == "unknown"
    assert "Could not detect" in env.notes


# ── Soroban / Stellar ──────────────────────────────────────────────────────


def test_detect_soroban(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path, "") == "soroban"


def test_detect_soroban_ignores_target(tmp_path: Path) -> None:
    _write(tmp_path / "target" / "release" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path, "") == "unknown"


def test_detect_soroban_not_plain_rust(tmp_path: Path) -> None:
    _write(tmp_path / "Cargo.toml", """\
[dependencies]
serde = "1.0"
""")
    assert detect_framework(tmp_path, "") == "unknown"


def test_foundry_takes_priority(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path, "") == "foundry"


def test_soroban_env_setup_no_cargo(tmp_path: Path) -> None:
    """When cargo is missing, notes should indicate it."""
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    from unittest.mock import patch
    with patch("audit_core.phases.p1_fingerprinting.environment_setup.which", return_value=False):
        env = run_environment_setup(tmp_path, {}, {})
    assert env.framework == "soroban"
    assert "cargo not found" in env.notes
