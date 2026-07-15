"""Golden fixtures and wiring tests for the NFT-safety pass (#1892).

Regression coverage for the two detector widenings and the comment/string
stripping added in #1892:

  * the ERC1155 length guard now also recognises the ``!=`` revert form
    (``if (ids.length != amounts.length) revert``), so idiomatic guarded code
    no longer false-positives;
  * the safe-mint post-hook state write now also recognises ``++`` / ``--`` /
    ``.increment()`` counter bumps, so the canonical ``_safeMint; nextId++``
    reentrancy shape is no longer missed;
  * comments/strings are stripped before matching, so a length guard hiding in
    a comment no longer suppresses the check (a false negative) and a state
    write inside a comment no longer satisfies the post-hook check (a false
    positive).
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.phases.p3_automated_triage.nft_scan import (
    find_nft_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_nft_issues([("N.sol", src)])}


# ---------------------------------------------------------------------------
# Baseline behaviour (must keep firing / staying quiet after the widenings).
# ---------------------------------------------------------------------------

# Classic safe-mint reentrancy: state written after the receiver hook fires.
SAFEMINT_COMPOUND = """
contract N is ERC721 {
    function mint(address to) external {
        _safeMint(to, nextId);
        balances[to] += 1;
    }
}
"""

# ERC1155 batch trusting parallel arrays with no length check at all.
BATCH_UNCHECKED = """
contract N is ERC1155 {
    function batchMint(address to, uint256[] ids, uint256[] amounts) external {
        for (uint256 i; i < ids.length; i++) {
            _mint(to, ids[i], amounts[i], "");
        }
    }
}
"""

# Guarded ERC1155 batch using the equality assertion form — no finding.
BATCH_EQ_GUARD = """
contract N is ERC1155 {
    function batchMint(address to, uint256[] ids, uint256[] amounts) external {
        require(ids.length == amounts.length, "len");
        for (uint256 i; i < ids.length; i++) {
            _mint(to, ids[i], amounts[i], "");
        }
    }
}
"""

# Safe-mint guarded by nonReentrant — no finding regardless of the state write.
SAFEMINT_GUARDED = """
contract N is ERC721 {
    function mint(address to) external nonReentrant {
        _safeMint(to, nextId);
        balances[to] += 1;
    }
}
"""


def test_classic_safemint_reentrancy_flagged():
    assert "erc721-safemint-reentrancy" in _shapes(SAFEMINT_COMPOUND)


def test_unchecked_batch_flagged():
    assert "erc1155-length-mismatch" in _shapes(BATCH_UNCHECKED)


def test_equality_length_guard_suppresses():
    assert "erc1155-length-mismatch" not in _shapes(BATCH_EQ_GUARD)


def test_nonreentrant_safemint_quiet():
    assert "erc721-safemint-reentrancy" not in _shapes(SAFEMINT_GUARDED)


# ---------------------------------------------------------------------------
# Regression fixtures for issue #1892.
# ---------------------------------------------------------------------------

# The idiomatic revert form of the length check uses ``!=``. Pre-fix the guard
# regex recognised only ``==``, so this safe code still fired the mismatch
# finding — a false positive. It must now be recognised and stay quiet.
BATCH_NEQ_GUARD = """
contract N is ERC1155 {
    function batchTransfer(address to, uint256[] ids, uint256[] amounts) external {
        if (ids.length != amounts.length) revert LengthMismatch();
        for (uint256 i; i < ids.length; i++) {
            _mint(to, ids[i], amounts[i], "");
        }
    }
}
"""

# The ``!=`` form with a plain (non-``.length``) left operand exercises the
# right-hand ``!= X.length`` alternative of the guard regex specifically.
BATCH_NEQ_GUARD_REVERSED = """
contract N is ERC1155 {
    function batchBurn(address from, uint256[] ids, uint256[] amounts) external {
        uint256 n = ids.length;
        if (n != amounts.length) revert LengthMismatch();
        for (uint256 i; i < n; i++) {
            _burn(from, ids[i], amounts[i]);
        }
    }
}
"""

# The canonical safe-mint shape: mint, then bump the id / supply counters with
# ``++``. Pre-fix the state-write regex matched only ``[-+]=`` / index writes,
# so the ``++`` counter bump after ``_safeMint`` was missed — a false negative.
SAFEMINT_INCREMENT = """
contract N is ERC721 {
    function mint(address to) external {
        _safeMint(to, nextId);
        nextId++;
        totalMinted++;
    }
}
"""

# The decrement variant (``--``) of the counter bump.
SAFEMINT_DECREMENT = """
contract N is ERC721 {
    function redeem(address to) external {
        _safeMint(to, nextId);
        remaining--;
    }
}
"""

# The OpenZeppelin Counters variant (``.increment()``) of the counter bump.
SAFEMINT_COUNTER_LIB = """
contract N is ERC721 {
    function mint(address to) external {
        _safeMint(to, _ids.current());
        _ids.increment();
    }
}
"""

# The only length guard lives in a comment; the live code has no check. Without
# stripping, the commented ``==`` suppressed the finding (a false negative).
BATCH_COMMENT_GUARD = """
contract N is ERC1155 {
    function batchMint(address to, uint256[] ids, uint256[] amounts) external {
        // guarded elsewhere: ids.length == amounts.length holds by construction
        for (uint256 i; i < ids.length; i++) {
            _mint(to, ids[i], amounts[i], "");
        }
    }
}
"""

# The only post-hook "state write" lives in a comment. Without stripping the
# commented ``+=`` satisfied the post-hook write check (a false positive).
SAFEMINT_COMMENT_WRITE = """
contract N is ERC721 {
    function mint(address to) external {
        _safeMint(to, nextId);
        // later we will do: totalMinted += 1;
    }
}
"""


def test_neq_length_guard_suppresses():
    # Idiomatic ``!=`` revert guard must be recognised → no false positive.
    assert "erc1155-length-mismatch" not in _shapes(BATCH_NEQ_GUARD)


def test_neq_length_guard_reversed_suppresses():
    assert "erc1155-length-mismatch" not in _shapes(BATCH_NEQ_GUARD_REVERSED)


def test_increment_after_safemint_flagged():
    # ``nextId++`` after ``_safeMint`` is the canonical reentrancy shape.
    assert "erc721-safemint-reentrancy" in _shapes(SAFEMINT_INCREMENT)


def test_decrement_after_safemint_flagged():
    assert "erc721-safemint-reentrancy" in _shapes(SAFEMINT_DECREMENT)


def test_counter_increment_after_safemint_flagged():
    assert "erc721-safemint-reentrancy" in _shapes(SAFEMINT_COUNTER_LIB)


def test_commented_length_guard_does_not_suppress():
    # A length guard that exists only in a comment must not hide the missing
    # runtime check — the batch is still unguarded.
    assert "erc1155-length-mismatch" in _shapes(BATCH_COMMENT_GUARD)


def test_commented_state_write_not_flagged():
    # A ``+=`` living only in a comment must not count as a post-hook state
    # write → no false-positive safe-mint reentrancy finding.
    assert "erc721-safemint-reentrancy" not in _shapes(SAFEMINT_COMMENT_WRITE)


# ---------------------------------------------------------------------------
# scan_findings mapping: detector id, severity, confidence, tag.
# ---------------------------------------------------------------------------

def test_scan_findings_severity_and_tag():
    findings = scan_findings([("N.sol", SAFEMINT_COMPOUND)])
    reentrancy = [f for f in findings if f.detector == "erc721-safemint-reentrancy"]
    assert reentrancy and reentrancy[0].severity == "high"
    assert reentrancy[0].confidence == "medium"
    assert reentrancy[0].description.startswith("[nft-safety]")


def test_scan_findings_length_mismatch_severity():
    findings = scan_findings([("N.sol", BATCH_UNCHECKED)])
    mismatch = [f for f in findings if f.detector == "erc1155-length-mismatch"]
    assert mismatch and mismatch[0].severity == "medium"


# ---------------------------------------------------------------------------
# Wiring: CLI + MCP entry points fold into static-analysis.json unchanged.
# ---------------------------------------------------------------------------

def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "N.sol").write_text(SAFEMINT_INCREMENT)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "nft-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "nft-scan")
    assert any(
        f["detector"] == "erc721-safemint-reentrancy" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import nft_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(nft_scan(str(repo), str(out)))
    assert any(r["tool"] == "nft-scan" for r in payload["runs"])
