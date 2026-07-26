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


# ---------------------------------------------------------------------------
# Regression fixtures for issue #2566: `safeTransferFrom` is not NFT-only.
# ---------------------------------------------------------------------------

# The canonical pull-then-credit ERC20 deposit. SafeERC20's safeTransferFrom
# moves fungible tokens and fires no receiver hook, so the reentrancy shape is
# structurally impossible here — the file contains no NFT code whatsoever.
ERC20_PULL_THEN_CREDIT = """
contract Vault {
    using SafeERC20 for IERC20;
    function deposit(uint256 amount) external {
        uint256 balBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - balBefore;
        balances[msg.sender] += received;
    }
}
"""

# The Uniswap-style low-level ERC20 helper shares the `_safeTransfer` name with
# the ERC721 internal, and likewise calls no hook.
ERC20_LOWLEVEL_SAFE_TRANSFER = """
contract Pair {
    function skim(address to, uint256 amount) external {
        _safeTransfer(token0, to, amount);
        reserves[token0] -= amount;
    }
}
"""

# A real NFT move via an explicit ERC721 cast — still the reentrancy shape.
NFT_SAFE_TRANSFER_CAST = """
contract Escrow {
    function release(address to, uint256 tokenId) external {
        IERC721(nft).safeTransferFrom(address(this), to, tokenId);
        deposits[tokenId] = 0;
    }
}
"""

# A real NFT move with no cast, identified by its token-id argument.
NFT_SAFE_TRANSFER_TOKENID = """
contract Market {
    function claim(address to, uint256 tokenId) external {
        nft.safeTransferFrom(address(this), to, tokenId, "");
        owners[tokenId] = to;
    }
}
"""

# An ERC20 pull followed further down by a genuine NFT move: the hook search
# must not stop at the first name-matching call and conclude "ERC20, quiet".
ERC20_PULL_THEN_NFT_MINT = """
contract Sale {
    using SafeERC20 for IERC20;
    function buy(uint256 price) external {
        token.safeTransferFrom(msg.sender, address(this), price);
        _safeMint(msg.sender, nextId);
        nextId++;
    }
}
"""


def test_erc20_pull_then_credit_not_safemint_reentrancy():
    # SafeERC20's `token.safeTransferFrom(from, to, amount)` was read as an
    # ERC-721 receiver-hook call, so the canonical ERC-20 deposit raised a HIGH
    # erc721-safemint-reentrancy on a file with no NFT code at all. (#2566)
    assert "erc721-safemint-reentrancy" not in _shapes(ERC20_PULL_THEN_CREDIT)


def test_erc20_lowlevel_safe_transfer_not_safemint_reentrancy():
    # `_safeTransfer(token, to, amount)` is the ERC-20 low-level helper, not an
    # ERC-721 transfer; it runs no onERC721Received hook to reenter. (#2566)
    assert "erc721-safemint-reentrancy" not in _shapes(
        ERC20_LOWLEVEL_SAFE_TRANSFER)


def test_nft_safe_transfer_with_cast_still_flagged():
    # The narrowing must not silence the real shape: an IERC721 cast is a
    # positive NFT signal, so the post-hook state write still fires. (#2566)
    assert "erc721-safemint-reentrancy" in _shapes(NFT_SAFE_TRANSFER_CAST)


def test_nft_safe_transfer_with_tokenid_arg_still_flagged():
    # A tokenId argument identifies the NFT move even without a cast. (#2566)
    assert "erc721-safemint-reentrancy" in _shapes(NFT_SAFE_TRANSFER_TOKENID)


def test_nft_mint_after_erc20_pull_still_flagged():
    # The ERC-20 pull comes first textually; the NFT hook further down is the
    # one that matters, so scanning must not stop at the first name. (#2566)
    assert "erc721-safemint-reentrancy" in _shapes(ERC20_PULL_THEN_NFT_MINT)


# ---------------------------------------------------------------------------
# Regression fixtures for issue #2657: forwarding is not indexing.
# ---------------------------------------------------------------------------

# OpenZeppelin v5 ERC1155 centralises the ids/values length check in `_update`;
# the batch entry points only forward the arrays on. Demanding the guard in the
# forwarding frame flagged all four of them.
OZ_V5_BATCH_FORWARDING = """
contract ERC1155 {
    function safeBatchTransferFrom(
        address from, address to, uint256[] memory ids,
        uint256[] memory values, bytes memory data
    ) public virtual {
        address sender = _msgSender();
        if (from != sender && !isApprovedForAll(from, sender)) {
            revert ERC1155MissingApprovalForAll(sender, from);
        }
        _safeBatchTransferFrom(from, to, ids, values, data);
    }

    function _safeBatchTransferFrom(
        address from, address to, uint256[] memory ids,
        uint256[] memory values, bytes memory data
    ) internal {
        _updateWithAcceptanceCheck(from, to, ids, values, data);
    }

    function _mintBatch(
        address to, uint256[] memory ids, uint256[] memory values,
        bytes memory data
    ) internal {
        _updateWithAcceptanceCheck(address(0), to, ids, values, data);
    }

    function _burnBatch(
        address from, uint256[] memory ids, uint256[] memory values
    ) internal {
        _updateWithAcceptanceCheck(from, address(0), ids, values, "");
    }

    function _update(
        address from, address to, uint256[] memory ids,
        uint256[] memory values
    ) internal virtual {
        if (ids.length != values.length) {
            revert ERC1155InvalidArrayLength(ids.length, values.length);
        }
        for (uint256 i = 0; i < ids.length; ++i) {
            _balances[ids[i]][from] -= values[i];
        }
    }
}
"""

# A forwarding entry point whose callee really is unguarded: the finding must
# survive, anchored to the frame that indexes the arrays.
BATCH_FORWARDS_TO_UNGUARDED = """
contract N is ERC1155 {
    function batchMint(address to, uint256[] ids, uint256[] amounts) external {
        _batchMint(to, ids, amounts);
    }

    function _batchMint(address to, uint256[] ids, uint256[] amounts) internal {
        for (uint256 i; i < ids.length; i++) {
            _mint(to, ids[i], amounts[i], "");
        }
    }
}
"""


def test_oz_v5_batch_forwarding_quiet():
    # OZ v5's batch entry points forward ids/values to `_update`, which holds
    # the length check; flagging every forwarding frame is a false positive on
    # the most-deployed ERC1155 implementation there is. (#2657)
    assert "erc1155-length-mismatch" not in _shapes(OZ_V5_BATCH_FORWARDING)


def test_forwarding_batch_flagged_at_the_indexing_frame():
    # Suppressing the forwarding frame must not lose a genuinely unguarded
    # batch: the callee that indexes ids/amounts is still reported, once. (#2657)
    issues = [i for i in find_nft_issues([("N.sol", BATCH_FORWARDS_TO_UNGUARDED)])
              if i.shape == "erc1155-length-mismatch"]
    assert [i.snippet for i in issues] == ["function _batchMint"]
