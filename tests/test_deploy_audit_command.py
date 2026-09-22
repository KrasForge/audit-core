"""Regression guards for the remote audit deployment slash command."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMAND = ROOT / ".claude" / "commands" / "deploy-audit.md"


def test_deploy_audit_preserves_full_audit_and_secret_boundaries() -> None:
    text = COMMAND.read_text()

    assert text.startswith("---\n")
    assert "argument-hint: <github-repo-url>" in text
    assert "Never run `terraform apply`" in text
    assert "`audit-core run` is only the automated p0-p3 sweep" in text
    assert "Never use\n   `--dangerously-skip-permissions`" in text
    assert "never put a token, password, API key, or signed URL" in text
    assert "/srv/audit-worker/ACTIVE_AUDIT" in text
    assert "streaming JSON" in text


def test_documented_slash_command_count_matches_command_directory() -> None:
    commands = list((ROOT / ".claude" / "commands").glob("*.md"))
    assert len(commands) == 19

    for relative_path in (
        "README.md",
        "docs/README.md",
        "docs/claude-code.md",
        "docs/subagents.md",
    ):
        assert "19" in (ROOT / relative_path).read_text(), relative_path
