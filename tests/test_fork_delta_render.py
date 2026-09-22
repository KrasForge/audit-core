"""Tests for the fork-delta Markdown renderer (#232)."""

from __future__ import annotations

import sys

from audit_core.phases.p1_fingerprinting.fork_delta import base_source, run_fork_delta
from audit_core.render import render

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")


def _fork_with_value_change() -> str:
    inject = (
        "    function drain(address to, uint value) external {\n"
        "        payable(to).transfer(value);\n"
        "    }\n\n"
    )
    return BASE.replace(
        "    function _mint(address to, uint value) internal {",
        inject + "    function _mint(address to, uint value) internal {",
    )


def test_render_lists_review_queue_with_locations_and_tags():
    art = run_fork_delta([("src/Token.sol", _fork_with_value_change())])
    md = render("fork-delta.json", art)
    assert "Fork-Delta Review Queue" in md
    assert "Prioritised Review Queue" in md
    # a file:line locator
    assert "src/Token.sol:" in md
    # the risk tag of the injected value-moving change
    assert "value" in md
    # base identification surfaced
    assert "uniswap-v2-core@1.0.0" in md


def test_render_empty_artefact():
    md = render("fork-delta.json", {"forks": [], "reviewOrder": []})
    assert "No forks" in md


def test_render_registered_for_artifact_name():
    assert render("fork-delta.json", {"forks": [], "reviewOrder": []}) != ""


def test_cli_markdown_flag_writes_sibling(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Token.sol").write_text(_fork_with_value_change())
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "fork-delta", str(repo), "--output-dir", str(out), "--markdown"],
    )
    main()
    md_path = out / "p1_fingerprinting" / "fork-delta.md"
    assert md_path.is_file()
    assert "Prioritised Review Queue" in md_path.read_text()


def test_empty_result_renders_the_coverage_limitation():
    """The .md must not read cleaner than the JSON it renders.

    "0 forks" is a miss against a four-entry curated registry, and the JSON says
    so in `coverageLimitation` (#3311). The renderer dropped that field in both
    branches, so the artefact a reader skims said only "_No forks of known
    upstreams identified._" — the verified-clean reading the JSON text exists to
    prevent — and never showed the upstreams the tree names itself, which on a
    target whose lineage is outside the registry is the only lead there is.
    """
    art = {
        "forks": [],
        "reviewOrder": [],
        "coverageLimitation": (
            "no match against the 4 curated upstream(s) in the registry. "
            "UNKNOWN, not clean"
        ),
        "selfDeclaredUpstreams": [
            {"repo": "bitcoin/bitcoin", "declaredIn": ["src/BTCUtils.sol"]},
        ],
    }
    md = render("fork-delta.json", art)
    assert "UNKNOWN, not clean" in md
    assert "bitcoin/bitcoin" in md
    assert "src/BTCUtils.sol" in md


def test_identified_forks_also_carry_the_coverage_limitation():
    """An identified-but-undiffed fork is the other half of the same defect."""
    art = {
        "forks": [{"contract": "C", "forkBase": "b", "version": "1",
                   "baseContract": "B", "confidence": 1.0}],
        "reviewOrder": [],
        "coverageLimitation": "1 of 1 identified fork(s) have no upstream snapshot",
    }
    assert "no upstream snapshot" in render("fork-delta.json", art)
