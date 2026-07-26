"""Regression tests for ``account_compat_scan`` (phase-3 issue #1889).

Two shapes are covered:

* **missing-erc1271-support** — comments / string literals are stripped before
  matching, so an ``ecrecover`` parked in a comment no longer fabricates a
  finding (FP), and a bare ``1271`` / ``EIP-1271`` token no longer suppresses it
  (FN): only a real ``isValidSignature`` / ``SignatureChecker`` reference does.
  The pass now emits at most one finding per file (dedup).
* **unsafe-erc721-transfer** — stripping applies here too, so an ``IERC721(``
  hint that lives only in a comment can't misclassify an ERC20 ``transferFrom``.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage._solparse import line_of
from audit_core.phases.p3_automated_triage.account_compat_scan import (
    find_account_compat_issues,
    scan_findings,
)


def _issues(src: str, path: str = "C.sol"):
    return find_account_compat_issues([(path, src)])


def _shapes(src: str) -> list[str]:
    return [i.shape for i in _issues(src)]


# -- missing-erc1271-support: comment / string false positives ---------------

def test_ecrecover_in_line_comment_not_flagged():
    src = """
contract C {
    // legacy: address s = ecrecover(h, v, r, s); was removed
    function f() external pure returns (uint256) { return 1; }
}
"""
    assert "missing-erc1271-support" not in _shapes(src)


def test_ecrecover_in_block_comment_not_flagged():
    src = """
contract C {
    /* prior art used ecrecover(hash, v, r, s) directly */
    function f() external pure returns (uint256) { return 1; }
}
"""
    assert "missing-erc1271-support" not in _shapes(src)


def test_ecrecover_in_string_literal_not_flagged():
    src = '''
contract C {
    function f() external pure returns (string memory) {
        return "call ecrecover(h,v,r,s) off-chain";
    }
}
'''
    assert "missing-erc1271-support" not in _shapes(src)


def test_real_ecrecover_still_flagged():
    src = """
contract C {
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address o) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == o, "bad");
    }
}
"""
    assert "missing-erc1271-support" in _shapes(src)


# -- missing-erc1271-support: a bare "1271" token must not suppress -----------

def test_bare_1271_literal_in_code_does_not_suppress():
    # A decimal ``1271`` literal in live code (e.g. a chain id) is not an
    # EIP-1271 path; the old ``\b1271\b`` alternative wrongly matched it.
    src = """
contract C {
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address o) external {
        require(block.chainid == 1271, "wrong chain");
        address signer = ecrecover(h, v, r, s);
        require(signer == o, "bad");
    }
}
"""
    assert "missing-erc1271-support" in _shapes(src)


def test_eip1271_mention_in_comment_does_not_suppress():
    # A comment referencing EIP-1271 / isValidSignature is not a real code path.
    src = """
contract C {
    // TODO: add EIP-1271 isValidSignature support for smart wallets
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address o) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == o, "bad");
    }
}
"""
    assert "missing-erc1271-support" in _shapes(src)


def test_real_isvalidsignature_path_suppresses():
    src = """
contract C {
    function auth(bytes32 h, bytes memory sig, address o) external view {
        address signer = ecrecover(h, uint8(sig[64]), bytes32(0), bytes32(0));
        if (signer != o) {
            require(IERC1271(o).isValidSignature(h, sig) == 0x1626ba7e, "bad");
        }
    }
}
"""
    assert "missing-erc1271-support" not in _shapes(src)


def test_signaturechecker_path_suppresses():
    src = """
contract C {
    function auth(bytes32 h, bytes memory sig, address o) external view {
        address signer = ecrecover(h, uint8(sig[64]), bytes32(0), bytes32(0));
        require(
            signer == o || SignatureChecker.isValidSignatureNow(o, h, sig),
            "bad");
    }
}
"""
    assert "missing-erc1271-support" not in _shapes(src)


def test_low_level_selector_string_erc1271_path_suppresses():
    # A real EIP-1271 fallback reached via a low-level call names the method only
    # inside the selector string literal. String literals are stripped for the
    # ecrecover/transferFrom signals, but the EIP-1271 suppression check must run
    # against a strings-preserved variant so this legitimate fallback suppresses.
    src = '''
contract C {
    function auth(bytes32 h, bytes memory sig, address o) external view {
        address signer = ecrecover(h, uint8(sig[64]), bytes32(0), bytes32(0));
        if (signer != o) {
            (bool ok, bytes memory ret) = o.staticcall(
                abi.encodeWithSignature("isValidSignature(bytes32,bytes)", h, sig));
            require(ok && bytes4(ret) == 0x1626ba7e, "bad");
        }
    }
}
'''
    assert "missing-erc1271-support" not in _shapes(src)


# -- missing-erc1271-support: per-file dedup ---------------------------------

def test_multiple_ecrecover_calls_dedup_to_one_finding():
    src = """
contract C {
    function a(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
    function b(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
    function c(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""
    hits = [i for i in _issues(src) if i.shape == "missing-erc1271-support"]
    assert len(hits) == 1
    # anchored to the first ecrecover occurrence
    assert hits[0].line == 4


def test_dedup_is_per_file_not_global():
    src = """
contract C {
    function a(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""
    issues = find_account_compat_issues([("A.sol", src), ("B.sol", src)])
    hits = [i for i in issues if i.shape == "missing-erc1271-support"]
    assert {i.file for i in hits} == {"A.sol", "B.sol"}
    assert len(hits) == 2


# -- line numbers preserved through stripping --------------------------------

def test_line_number_correct_after_block_comment():
    src = """
contract C {
    /*
     * multi-line notice
     * spanning several rows
     */
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address o) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == o, "bad");
    }
}
"""
    hits = [i for i in _issues(src) if i.shape == "missing-erc1271-support"]
    assert len(hits) == 1
    # ecrecover sits on line 8 (1-based); the stripped block comment above must
    # not shift the reported location.
    assert hits[0].line == 8


# -- unsafe-erc721-transfer: stripping applies to the transfer path too ------

def test_erc721_hint_in_comment_does_not_flag_erc20_transfer():
    # An ERC20 transferFrom whose line carries an "IERC721(" only inside a
    # trailing comment must not be misclassified as an unsafe NFT move.
    src = """
contract C {
    IERC20 token;
    function pull(address from, address to, uint256 amount) external {
        token.transferFrom(from, to, amount); // not IERC721(token) here
    }
}
"""
    assert "unsafe-erc721-transfer" not in _shapes(src)


def test_unsafe_erc721_transfer_still_flagged_with_raw_snippet():
    src = """
contract C {
    function move(address nft, address to, uint256 tokenId) external {
        IERC721(nft).transferFrom(msg.sender, to, tokenId);
    }
}
"""
    hits = [i for i in _issues(src) if i.shape == "unsafe-erc721-transfer"]
    assert len(hits) == 1
    assert hits[0].line == 4
    # the snippet is taken from the raw source line
    assert "transferFrom" in hits[0].snippet


# -- line numbering agrees with ``_solparse.line_of`` ------------------------

def test_erc721_line_number_matches_line_of_on_form_feed_source():
    # A source carrying a form feed reported the NFT-transfer finding one line
    # too high: the loop numbered with ``str.splitlines()``, which breaks on
    # ``\f`` as well as ``\n``, while ``_solparse.line_of`` counts ``\n`` only.
    # The auditor opening the reported line lands on the wrong statement. (#2770)
    src = (
        "contract C {\n"
        "\x0c    function move(address nft, address to, uint256 id) external {\n"
        "        IERC721(nft).transferFrom(msg.sender, to, id);\n"
        "    }\n"
        "}\n"
    )
    hits = [i for i in _issues(src) if i.shape == "unsafe-erc721-transfer"]
    assert len(hits) == 1
    assert hits[0].line == line_of(src, src.index(".transferFrom"))
    assert hits[0].line == 3
    assert "transferFrom" in hits[0].snippet


def test_both_shapes_use_the_same_line_scheme_on_form_feed_source():
    # Both shapes in one form-feed-carrying file must anchor on the same
    # ``\n``-based numbering; previously the NFT hit was shifted by the form feed
    # while the ecrecover hit (``line_of``) was not, so the same file reported two
    # disagreeing line numbers for adjacent statements. (#2770)
    src = (
        "contract C {\n"
        "\x0c    function f(address nft, address to, uint256 id,\n"
        "               bytes32 h, uint8 v, bytes32 r, bytes32 s) external {\n"
        "        IERC721(nft).transferFrom(msg.sender, to, id);\n"
        "        address signer = ecrecover(h, v, r, s);\n"
        "    }\n"
        "}\n"
    )
    lines = {i.shape: i.line for i in _issues(src)}
    assert lines["unsafe-erc721-transfer"] == line_of(src, src.index(".transferFrom"))
    assert lines["missing-erc1271-support"] == line_of(src, src.index("ecrecover("))
    assert lines["missing-erc1271-support"] - lines["unsafe-erc721-transfer"] == 1


def test_snippet_tracks_the_reported_line_on_form_feed_source():
    # The raw snippet is indexed by the reported line number, so the raw-line list
    # has to be split the same way; a ``splitlines()``-built list paired with a
    # ``line_of`` line number quoted the wrong source line back to the auditor for
    # the ecrecover shape. (#2770)
    src = (
        "contract C {\n"
        "\x0c    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {\n"
        "        address signer = ecrecover(h, v, r, s);\n"
        "    }\n"
        "}\n"
    )
    hits = [i for i in _issues(src) if i.shape == "missing-erc1271-support"]
    assert len(hits) == 1
    assert hits[0].line == 3
    assert hits[0].snippet.startswith("address signer = ecrecover(")


# -- static-analysis output shape --------------------------------------------

def test_scan_findings_shape_and_severity():
    src = """
contract C {
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address o) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == o, "bad");
    }
}
"""
    findings = scan_findings([("C.sol", src)])
    erc1271 = [f for f in findings if f.detector == "missing-erc1271-support"]
    assert len(erc1271) == 1
    assert erc1271[0].severity == "low"
    assert erc1271[0].confidence == "low"
    assert erc1271[0].description.startswith("[account-compatibility]")
