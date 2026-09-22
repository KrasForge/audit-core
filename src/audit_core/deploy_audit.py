"""Claude-backed launcher for the GCP audit deployment command.

The deployment workflow is deliberately defined once, in
``.claude/commands/deploy-audit.md``.  This module gives non-interactive and CI
callers a normal ``audit-core deploy-audit`` entrypoint without maintaining a
second cloud orchestration implementation that can drift from the slash
command's safety contract.

The pure core validates untrusted command-line values and builds the Claude
prompt.  :func:`run_deploy_audit` is the thin imperative shell that starts
Claude Code in print mode.  Terraform and gcloud are invoked by the checked-in
slash command, not directly here.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


class DeployAuditError(ValueError):
    """A deployment request cannot be launched safely."""


@dataclass(frozen=True, slots=True)
class DeployAuditRequest:
    """Validated inputs to one remote full-audit deployment."""

    repo_url: str
    competition_url: str = ""
    target_ref: str = ""
    worker: str = ""


_SAFE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+@-]{0,199}$")
_SAFE_WORKER = re.compile(r"^worker-[0-9]{2}$")


def _public_https_url(value: str, label: str) -> str:
    """Return a normalized non-credential URL or raise.

    Deployment URLs are copied into a Claude prompt, process arguments, remote
    Git commands, and a non-secret receipt.  Refusing user-info, query strings,
    and fragments is intentionally stricter than Git: it prevents access tokens
    and signed parameters from leaking through any of those surfaces.
    """
    candidate = str(value or "").strip()
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise DeployAuditError(f"{label} must be an https URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise DeployAuditError(
            f"{label} must not contain credentials, a query string, or a fragment"
        )
    if any(ord(char) < 32 or char.isspace() for char in candidate):
        raise DeployAuditError(f"{label} contains whitespace or control characters")
    return candidate.rstrip("/")


def _git_ref(value: str) -> str:
    candidate = str(value or "").strip()
    if not candidate:
        return ""
    if (
        not _SAFE_REF.fullmatch(candidate)
        or candidate.startswith("-")
        or ".." in candidate
        or "@{" in candidate
        or "//" in candidate
        or candidate.endswith((".", "/"))
    ):
        raise DeployAuditError("ref is not a safe Git ref or commit")
    return candidate


def _worker(value: str) -> str:
    candidate = str(value or "").strip()
    if candidate and not _SAFE_WORKER.fullmatch(candidate):
        raise DeployAuditError("worker must have the form worker-NN")
    return candidate


def make_request(
    repo_url: str,
    *,
    competition_url: str = "",
    target_ref: str = "",
    worker: str = "",
) -> DeployAuditRequest:
    """Validate raw CLI inputs and construct an immutable request."""
    return DeployAuditRequest(
        repo_url=_public_https_url(repo_url, "repo URL"),
        competition_url=(
            _public_https_url(competition_url, "competition URL")
            if competition_url
            else ""
        ),
        target_ref=_git_ref(target_ref),
        worker=_worker(worker),
    )


def build_deploy_prompt(request: DeployAuditRequest) -> str:
    """Build the slash-command invocation consumed by Claude Code."""
    parts = ["/deploy-audit", request.repo_url]
    if request.competition_url:
        parts.append(request.competition_url)
    if request.target_ref:
        parts.extend(["--ref", request.target_ref])
    if request.worker:
        parts.extend(["--worker", request.worker])
    return shlex.join(parts)


def default_driver_root() -> Path:
    """Return the source checkout containing the deployment slash command."""
    return Path(__file__).resolve().parents[2]


def run_deploy_audit(
    request: DeployAuditRequest,
    *,
    driver_root: Path | None = None,
    claude_binary: str = "claude",
) -> int:
    """Run the deployment slash command through headless Claude Code."""
    root = (driver_root or default_driver_root()).resolve()
    command_file = root / ".claude" / "commands" / "deploy-audit.md"
    if not command_file.is_file():
        raise DeployAuditError(
            "deploy-audit requires an audit-core source checkout containing "
            ".claude/commands/deploy-audit.md"
        )
    if not claude_binary or shutil.which(claude_binary) is None:
        raise DeployAuditError(
            f"Claude Code executable not found: {claude_binary or '<empty>'}"
        )

    argv = [
        claude_binary,
        "-p",
        build_deploy_prompt(request),
        "--output-format",
        "stream-json",
        "--verbose",
    ]
    try:
        completed = subprocess.run(argv, cwd=root, check=False)
    except OSError as exc:
        raise DeployAuditError(f"failed to start Claude Code: {exc}") from exc
    return completed.returncode
