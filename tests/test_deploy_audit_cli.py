"""CLI and pure-core tests for remote audit deployment."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.cli import _subparser_action, build_parser
from audit_core.deploy_audit import (
    DeployAuditError,
    build_deploy_prompt,
    make_request,
    run_deploy_audit,
)

ROOT = Path(__file__).resolve().parents[1]


def test_deploy_audit_parser_surface() -> None:
    parser = build_parser(include_packs=False)
    command = _subparser_action(parser).choices["deploy-audit"]
    args = command.parse_args([
        "https://github.com/example/protocol.git",
        "--competition-url", "https://cantina.xyz/competitions/example",
        "--ref", "v1.2.3",
        "--worker", "worker-03",
        "--print-prompt",
    ])

    assert args.repo_url == "https://github.com/example/protocol.git"
    assert args.target_ref == "v1.2.3"
    assert args.worker == "worker-03"
    assert args.print_prompt is True


def test_prompt_preserves_the_slash_command_as_source_of_truth() -> None:
    request = make_request(
        "https://github.com/example/protocol.git/",
        competition_url="https://cantina.xyz/competitions/example/",
        target_ref="0123456789abcdef",
        worker="worker-05",
    )

    assert build_deploy_prompt(request) == (
        "/deploy-audit https://github.com/example/protocol.git "
        "https://cantina.xyz/competitions/example --ref 0123456789abcdef "
        "--worker worker-05"
    )


@pytest.mark.parametrize(
    "repo_url",
    [
        "http://github.com/example/protocol",
        "https://token@github.com/example/protocol",
        "https://github.com/example/protocol?token=secret",
        "https://github.com/example/protocol#main",
        "not-a-url",
    ],
)
def test_repo_url_rejects_credential_leak_surfaces(repo_url: str) -> None:
    with pytest.raises(DeployAuditError):
        make_request(repo_url)


@pytest.mark.parametrize("ref", ["--upload-pack=x", "main..evil", "a@{1}", "a b"])
def test_ref_rejects_unsafe_git_syntax(ref: str) -> None:
    with pytest.raises(DeployAuditError):
        make_request("https://github.com/example/protocol", target_ref=ref)


def test_runner_uses_headless_claude_without_permission_bypass() -> None:
    request = make_request("https://github.com/example/protocol")
    completed = subprocess.CompletedProcess([], 0)

    with (
        patch("audit_core.deploy_audit.shutil.which", return_value="/usr/bin/claude"),
        patch("audit_core.deploy_audit.subprocess.run", return_value=completed) as run,
    ):
        assert run_deploy_audit(request, driver_root=ROOT) == 0

    argv = run.call_args.args[0]
    assert argv[:3] == [
        "claude", "-p", "/deploy-audit https://github.com/example/protocol",
    ]
    assert "--output-format" in argv
    assert "stream-json" in argv
    assert "--dangerously-skip-permissions" not in argv
    assert run.call_args.kwargs["cwd"] == ROOT
    assert run.call_args.kwargs["check"] is False


def test_cli_print_prompt_is_offline() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "audit_core.cli",
            "deploy-audit",
            "https://github.com/example/protocol",
            "--ref",
            "main",
            "--print-prompt",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == (
        "/deploy-audit https://github.com/example/protocol --ref main"
    )
