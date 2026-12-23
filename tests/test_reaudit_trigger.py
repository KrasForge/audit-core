"""From a re-audit delta to the command that re-audits it. (AUDIT-212)"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core.cli import main
from audit_core.reaudit_trigger import build_inputs, make_trigger

BASE, HEAD = "a" * 40, "b" * 40


def _d(action: str) -> dict:
    return {"change": "src/A.sol", "action": action, "reason": "r"}


def _trigger(*actions: str, **kw) -> dict:
    return make_trigger([_d(a) for a in actions], **{"repo": "/r", "base": BASE, "head": HEAD, **kw})


class TestDecision:
    @pytest.mark.parametrize(("actions", "mode"), [
        ((), "none"), (("no-op",), "none"), (("no-op", "diff-aware-audit"), "pr-diff"),
        (("diff-aware-audit", "full-reaudit"), "full"), (("re-scope",), "full"),
        (("something-new",), "pr-diff")])
    def test_the_heaviest_change_decides(self, actions, mode):
        assert _trigger(*actions)["mode"] == mode

    def test_commands_pin_both_ends(self):
        assert _trigger("diff-aware-audit")["commands"] == [
            f"/review-diff /r {BASE} {HEAD}",
            f"/audit /r --mode pr-diff --base {BASE} --head {HEAD}"]

    def test_working_tree_is_not_pinned(self):
        t = _trigger("diff-aware-audit", head="")
        assert not t["pinned"] and "--head" not in t["commands"][1]

    def test_no_base_blocks_instead_of_guessing(self):
        t = _trigger("diff-aware-audit", base="")
        assert t["mode"] == "blocked" and not t["commands"]

    def test_repo_path_is_quoted(self):
        assert "'/r; rm -rf x'" in _trigger("diff-aware-audit", repo="/r; rm -rf x")["commands"][0]


def test_build_inputs():
    assert build_inputs(["README.md", "lib/solmate", "lib/x/src/A.sol", "sub/foundry.toml",
                         "lib/notes.md", "src/A.sol"]) == ["lib/solmate", "sub/foundry.toml"]


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=repo,
                          check=True, capture_output=True, text=True).stdout.strip()


def _delta(tmp_path: Path, monkeypatch, change: dict[str, str]) -> tuple[dict, str, str]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src/A.sol").write_text("contract A {}")
    (repo / "src/B.sol").write_text("contract B {}")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "1")
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "audited")
    for name, text in change.items():
        (repo / name).write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "2")
    baseline = tmp_path / "base.json"
    baseline.write_text('{"findings": []}')
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", [
        "audit-core", "--allow-open-phases", "reaudit-delta", str(repo), "--baseline",
        str(baseline), "--since", "audited", "--until", "main", "--output-dir", str(out)])
    main()
    data = json.loads((out / "p10_monitoring/reaudit-delta.json").read_text())
    return data["trigger"], base, _git(repo, "rev-parse", "HEAD")


def test_cli_resolves_names_to_commits(tmp_path, monkeypatch):
    trigger, base, head = _delta(tmp_path, monkeypatch, {"src/A.sol": "contract A { uint x; }"})
    assert (trigger["mode"], trigger["base"], trigger["head"]) == ("pr-diff", base, head)


def test_config_change_alone_still_triggers(tmp_path, monkeypatch):
    trigger, _, _ = _delta(tmp_path, monkeypatch, {"foundry.toml": "[profile.default]\n"})
    assert trigger["mode"] == "pr-diff" and "foundry.toml" in trigger["reasons"][0]


def test_docs_change_triggers_nothing(tmp_path, monkeypatch):
    trigger, _, _ = _delta(tmp_path, monkeypatch, {"README.md": "x"})
    assert trigger["mode"] == "none" and trigger["commands"] == []
