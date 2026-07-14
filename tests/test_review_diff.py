"""Tests for PR-native diff review (review-diff, #1716)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from audit_core.review_diff import (
    changed_line_ranges,
    inline_comments,
    review_diff,
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True,
                   capture_output=True, text=True)


def _init_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    for rel, body in files.items():
        (repo / rel).write_text(body)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@t.co")
    _git(repo, "config", "user.name", "t")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return repo


BASE_VAULT = """
contract Vault {
    address owner;
    function admin() external { require(msg.sender == owner); }
}
"""

# Adds an Arbitrum L1 counterpart auth on a new line -> l2-alias-check-missing.
HEAD_VAULT = """
contract Vault {
    address owner;
    address l1Owner;
    function admin() external { require(msg.sender == owner); }
    function l1Config(uint256 v) external { require(msg.sender == l1Owner); }
}
"""


class TestChangedLineRanges:
    def test_added_lines_parsed(self, tmp_path):
        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        (repo / "src" / "Vault.sol").write_text(HEAD_VAULT)
        ranges = changed_line_ranges(repo, base)
        # The two new lines (l1Owner decl + l1Config fn) are inside added hunks.
        assert "src/Vault.sol" in ranges
        assert ranges["src/Vault.sol"]  # non-empty

    def test_bad_ref_is_empty(self, tmp_path):
        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        assert changed_line_ranges(repo, "not-a-ref") == {}


class TestReviewDiff:
    def test_finding_on_changed_line(self, tmp_path):
        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        (repo / "src" / "Vault.sol").write_text(HEAD_VAULT)

        review = review_diff(repo, base)
        assert review["changedFiles"] == ["src/Vault.sol"]
        alias = [f for f in review["findings"]
                 if f["detector"] == "l2-alias-check-missing"]
        assert alias, "the new L1-counterpart auth should be flagged"
        assert alias[0]["onChangedLine"] is True
        assert alias[0]["dependent"] is False
        assert review["counts"]["onChangedLine"] >= 1

    def test_unchanged_file_is_not_scanned_without_change(self, tmp_path):
        # A pre-existing bug in an untouched, non-dependent file is out of scope.
        repo = _init_repo(tmp_path, {
            "src/Vault.sol": BASE_VAULT,
            "src/Other.sol": HEAD_VAULT,  # carries an l2 bug, but never changes
        })
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        # Touch only Vault (no new bug).
        (repo / "src" / "Vault.sol").write_text(BASE_VAULT + "// touch\n")
        review = review_diff(repo, base)
        files = {f["file"] for f in review["findings"]}
        assert "src/Other.sol" not in files

    def test_severity_min_filters(self, tmp_path):
        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        (repo / "src" / "Vault.sol").write_text(HEAD_VAULT)
        review = review_diff(repo, base, severity_min="critical")
        # l2-alias-check-missing is high, below the critical floor.
        assert review["findings"] == []


class TestExplicitHeadRef:
    """With an explicit head ref that differs from the checkout, findings must be
    anchored against the head-commit's line numbers (which the diff hunk ranges
    use), not the working tree's — otherwise a finding on a genuinely changed
    line reads as off-diff and its inline comment is dropped (regression)."""

    def test_finding_anchored_to_head_not_worktree(self, tmp_path):
        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        # Commit the head version (adds the L1-counterpart auth -> l2 finding).
        (repo / "src" / "Vault.sol").write_text(HEAD_VAULT)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "head")
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        # Now shift the WORKING TREE so it differs from head: prepend padding,
        # left uncommitted. A worktree read would report the finding ~6 lines
        # lower than the diff's hunk range and mark it off-diff.
        (repo / "src" / "Vault.sol").write_text("// pad\n" * 6 + HEAD_VAULT)

        review = review_diff(repo, base, head)
        alias = [f for f in review["findings"]
                 if f["detector"] == "l2-alias-check-missing"]
        assert alias, "the L1-counterpart auth added at head must be flagged"
        # The reported line must be the head-commit line, which lies in the diff.
        ranges = changed_line_ranges(repo, base, head)
        assert alias[0]["line"] in ranges["src/Vault.sol"]
        assert alias[0]["onChangedLine"] is True
        # ...and it must survive into the inline-comment projection.
        assert any(c["path"] == "src/Vault.sol"
                   for c in inline_comments(review))

    def test_head_equal_to_checkout_still_works(self, tmp_path):
        # When head *is* the checkout, head-commit content == working tree, so the
        # behaviour is unchanged.
        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        (repo / "src" / "Vault.sol").write_text(HEAD_VAULT)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "head")
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        review = review_diff(repo, base, head)
        alias = [f for f in review["findings"]
                 if f["detector"] == "l2-alias-check-missing"]
        assert alias and alias[0]["onChangedLine"] is True


class TestInlineComments:
    def test_only_changed_line_findings_projected(self):
        review = {"findings": [
            {"onChangedLine": True, "severity": "high", "detector": "d1",
             "file": "a.sol", "line": 5, "description": "on the diff"},
            {"onChangedLine": False, "severity": "high", "detector": "d2",
             "file": "b.sol", "line": 9, "description": "off the diff"},
        ]}
        cs = inline_comments(review)
        assert len(cs) == 1
        assert cs[0]["path"] == "a.sol" and cs[0]["line"] == 5
        assert "[audit-core] HIGH: d1" in cs[0]["body"]

    def test_comment_body_is_redacted(self):
        secret = "0x" + "ab" * 32  # 64-hex private-key shape
        review = {"findings": [
            {"onChangedLine": True, "severity": "high", "detector": "leaked-key",
             "file": "a.sol", "line": 1, "description": f"hardcoded {secret}"},
        ]}
        body = inline_comments(review)[0]["body"]
        assert secret not in body
        assert "[REDACTED]" in body


class TestDedup:
    def test_new_comments_skips_already_present(self):
        from scripts.pr_review_comment import new_comments

        proposed = [
            {"path": "a.sol", "line": 5, "body": "**[audit-core] HIGH: d1**\n\nx"},
            {"path": "a.sol", "line": 9, "body": "**[audit-core] LOW: d2**\n\ny"},
        ]
        existing = [
            {"path": "a.sol", "line": 5, "body": "**[audit-core] HIGH: d1**\n\nx"},
        ]
        fresh = new_comments(proposed, existing)
        assert len(fresh) == 1
        assert fresh[0]["line"] == 9


class TestCli:
    def test_cli_writes_artifact(self, tmp_path, monkeypatch, capsys):
        from audit_core.cli import main

        repo = _init_repo(tmp_path, {"src/Vault.sol": BASE_VAULT})
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                              capture_output=True, text=True).stdout.strip()
        (repo / "src" / "Vault.sol").write_text(HEAD_VAULT)
        out = tmp_path / "out"
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "review-diff", str(repo), base,
            "--output-dir", str(out)])
        main()
        review = json.loads((out / "review-diff.json").read_text())
        assert any(f["detector"] == "l2-alias-check-missing"
                   for f in review["findings"])
