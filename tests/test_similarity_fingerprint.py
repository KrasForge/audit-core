"""Tests for Phase 1.3.5 — Similarity & Clone Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import SimilarityMatch
from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
    _build_local_registry,
    _compare_to_registry,
    _extract_addresses,
    _find_foundry_artifacts,
    _find_hardhat_artifacts,
    _find_solidity_sources,
    _write_etherscan_source_to_disk,
    bytecode_hash,
    canon_selector,
    normalise_bytecode,
    normalise_source,
    normalised_bytecode_hash,
    run_similarity_fingerprint,
    score_confidence,
    selector_overlap,
    source_hash,
    strip_0x,
    strip_cbor_metadata,
    strip_constructor_args,
)


def test_write_etherscan_rejects_path_traversal(tmp_path):
    # #932: an absolute or ../-containing path_key must not escape src/.
    payload = json.dumps({
        "language": "Solidity",
        "sources": {
            "Vault.sol": {"content": "contract Vault {}"},
            "../evil_escape.sol": {"content": "PWNED"},
        },
    })
    written = _write_etherscan_source_to_disk(tmp_path, "Vault", payload)
    assert any(w.endswith("Vault.sol") for w in written)
    assert not any("evil_escape" in w for w in written)
    # the ../ key would land at tmp_path/evil_escape.sol (outside src/) — rejected
    assert not (tmp_path / "evil_escape.sol").exists()


def test_strip_constructor_args_trims_trailing_zero_words():
    # #961: trailing all-zero 32-byte (constructor-arg) words are trimmed so a
    # clone differing only in zero arg words still matches; real code is kept.
    body = "6001600055"
    assert strip_constructor_args("0x" + body + "00" * 32) == body
    assert strip_constructor_args(body) == body  # no trailing zero word


# ── bytecode normalisation tests ──────────────────────────────────────────


class TestStrip0x:
    def test_with_prefix(self):
        assert strip_0x("0x608060") == "608060"

    def test_with_upper_prefix(self):
        assert strip_0x("0X608060") == "608060"

    def test_without_prefix(self):
        assert strip_0x("608060") == "608060"

    def test_empty(self):
        assert strip_0x("") == ""

    def test_whitespace(self):
        assert strip_0x("  0x608060  ") == "608060"


class TestStripCborMetadata:
    def test_strips_metadata(self):
        # Simulate: code + 10-byte metadata + 2-byte length (000a)
        code = "608060405260" * 5
        meta = "a2646970667358" + "00" * 3  # 10 bytes = 20 hex chars
        length = "000a"  # 10 bytes
        full = code + meta + length
        result = strip_cbor_metadata(full)
        assert result == code

    def test_no_metadata(self):
        code = "608060"
        result = strip_cbor_metadata(code)
        # Short code means length suffix would exceed code, so code returned as-is
        assert len(result) > 0

    def test_empty(self):
        assert strip_cbor_metadata("") == ""

    def test_short(self):
        assert strip_cbor_metadata("ab") == "ab"

    def test_with_0x_prefix(self):
        code = "608060405260" * 5
        meta = "a2646970667358" + "00" * 3
        length = "000a"
        full = "0x" + code + meta + length
        result = strip_cbor_metadata(full)
        assert result == code


class TestNormaliseBytecode:
    def test_strips_metadata(self):
        code = "608060405260" * 5
        meta = "a2646970667358" + "00" * 3
        length = "000a"
        full = code + meta + length
        assert normalise_bytecode(full) == code

    def test_idempotent_on_clean(self):
        code = "608060405200"
        assert normalise_bytecode(code) == code


class TestBytecodeHash:
    def test_consistent(self):
        h1 = bytecode_hash("608060405200")
        h2 = bytecode_hash("608060405200")
        assert h1 == h2
        assert len(h1) == 64

    def test_different_inputs(self):
        h1 = bytecode_hash("608060405200")
        h2 = bytecode_hash("608060405201")
        assert h1 != h2

    def test_empty(self):
        assert bytecode_hash("") == ""

    def test_strips_0x(self):
        h1 = bytecode_hash("0x608060405200")
        h2 = bytecode_hash("608060405200")
        assert h1 == h2

    def test_non_hex_returns_empty(self):
        # Foundry artifacts for library-linked contracts contain __$..$__
        # link placeholders; hashing must not raise (regression).
        assert bytecode_hash("0x__$abc123$__deadbeef") == ""


class TestNormalisedBytecodeHash:
    def test_basic(self):
        h = normalised_bytecode_hash("608060405200")
        assert len(h) == 64

    def test_empty(self):
        assert normalised_bytecode_hash("") == ""

    def test_metadata_stripped_same_hash(self):
        code = "608060405260" * 5
        meta1 = "a2646970667358" + "aa" * 3
        meta2 = "a2646970667358" + "bb" * 3
        length = "000a"
        h1 = normalised_bytecode_hash(code + meta1 + length)
        h2 = normalised_bytecode_hash(code + meta2 + length)
        assert h1 == h2


# ── selector overlap tests ────────────────────────────────────────────────


class TestSelectorOverlap:
    def test_identical(self):
        sels = ["a9059cbb", "70a08231", "18160ddd"]
        assert selector_overlap(sels, sels) == 1.0

    def test_disjoint(self):
        assert selector_overlap(["a9059cbb"], ["deadbeef"]) == 0.0

    def test_partial(self):
        a = ["a9059cbb", "70a08231"]
        b = ["a9059cbb", "deadbeef"]
        # Jaccard: 1/3
        result = selector_overlap(a, b)
        assert abs(result - 1 / 3) < 0.01

    def test_empty_both(self):
        assert selector_overlap([], []) == 0.0

    def test_one_empty(self):
        assert selector_overlap(["aa"], []) == 0.0


# ── source normalisation tests ────────────────────────────────────────────


class TestNormaliseSource:
    def test_strips_comments(self):
        src = "contract A { // comment\n uint x; /* block */ }"
        result = normalise_source(src)
        assert "//" not in result
        assert "/*" not in result

    def test_strips_pragma(self):
        src = "pragma solidity ^0.8.0;\ncontract A {}"
        result = normalise_source(src)
        assert "pragma" not in result

    def test_strips_import(self):
        src = 'import "./Base.sol";\ncontract A {}'
        result = normalise_source(src)
        assert "import" not in result

    def test_collapses_whitespace(self):
        src = "contract    A   {\n\n   uint   x;\n}"
        result = normalise_source(src)
        assert "    " not in result

    def test_empty(self):
        assert normalise_source("") == ""


class TestSourceHash:
    def test_consistent(self):
        src = "contract A { uint x; }"
        assert source_hash(src) == source_hash(src)

    def test_formatting_independent(self):
        s1 = "contract A {\n  uint x;\n}"
        s2 = "contract   A  {\n   uint   x;\n  }"
        assert source_hash(s1) == source_hash(s2)

    def test_comment_independent(self):
        s1 = "contract A { uint x; }"
        s2 = "contract A { /* comment */ uint x; // trailing\n}"
        assert source_hash(s1) == source_hash(s2)

    def test_empty(self):
        assert source_hash("") == ""


# ── address extraction ────────────────────────────────────────────────────


class TestAddressExtraction:
    def test_dict_addresses(self):
        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xABC"}}]}
        entries = _extract_addresses(scope)
        assert len(entries) == 1
        assert entries[0]["address"] == "0xABC"

    def test_list_addresses(self):
        scope = {"chains": [{"chainId": 1, "addresses": ["0xABC", "0xDEF"]}]}
        entries = _extract_addresses(scope)
        assert len(entries) == 2

    def test_empty(self):
        assert _extract_addresses({}) == []

    def test_multiple_chains(self):
        scope = {
            "chains": [
                {"chainId": 1, "addresses": {"a": "0x1"}},
                {"chainId": 137, "addresses": {"b": "0x2"}},
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 2


# ── file finder tests ─────────────────────────────────────────────────────


class TestFileFinders:
    def test_find_foundry_artifacts(self, tmp_path):
        out = tmp_path / "out" / "Token.sol"
        out.mkdir(parents=True)
        (out / "Token.json").write_text(
            json.dumps({"deployedBytecode": {"object": "6080"}})
        )
        arts = _find_foundry_artifacts(tmp_path)
        assert len(arts) == 1

    def test_find_foundry_no_out(self, tmp_path):
        assert _find_foundry_artifacts(tmp_path) == []

    def test_find_foundry_skips_dbg(self, tmp_path):
        out = tmp_path / "out" / "Token.sol"
        out.mkdir(parents=True)
        (out / "Token.json").write_text(json.dumps({"abi": []}))
        (out / "Token.dbg.json").write_text("{}")
        arts = _find_foundry_artifacts(tmp_path)
        assert len(arts) == 1
        assert ".dbg." not in arts[0].name

    def test_find_hardhat_artifacts(self, tmp_path):
        arts_dir = tmp_path / "artifacts" / "contracts" / "Token.sol"
        arts_dir.mkdir(parents=True)
        (arts_dir / "Token.json").write_text(
            json.dumps({"abi": [], "bytecode": "0x6080"})
        )
        arts = _find_hardhat_artifacts(tmp_path)
        assert len(arts) == 1

    def test_find_hardhat_no_dir(self, tmp_path):
        assert _find_hardhat_artifacts(tmp_path) == []

    def test_find_solidity_sources(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token {}")
        (src / "Utils.sol").write_text("library Utils {}")
        sols = _find_solidity_sources(tmp_path)
        assert len(sols) == 2

    def test_find_solidity_no_src(self, tmp_path):
        assert _find_solidity_sources(tmp_path) == []


# ── local registry tests ─────────────────────────────────────────────────


def _make_foundry_artifact(
    tmp_path: Path, name: str, bytecode: str, abi: list | None = None,
) -> Path:
    out = tmp_path / "out" / f"{name}.sol"
    out.mkdir(parents=True, exist_ok=True)
    art = out / f"{name}.json"
    data = {
        "deployedBytecode": {"object": bytecode},
        "bytecode": {"object": bytecode},
    }
    if abi is not None:
        data["abi"] = abi
    art.write_text(json.dumps(data))
    return art


class TestBuildLocalRegistry:
    def test_basic(self, tmp_path):
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 1
        assert reg[0]["bytecodeHash"] != ""
        assert reg[0]["codeSize"] == 6

    def test_multiple(self, tmp_path):
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        _make_foundry_artifact(tmp_path, "Vault", "608060405201")
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 2

    def test_with_abi(self, tmp_path):
        abi = [
            {"type": "function", "name": "transfer",
             "inputs": [{"type": "address"}, {"type": "uint256"}],
             "outputs": [{"type": "bool"}]},
        ]
        _make_foundry_artifact(tmp_path, "Token", "608060405200", abi)
        reg = _build_local_registry(tmp_path)
        # Selectors are keccak256(signature)[:4], not the raw signature string,
        # so they compare directly against on-chain selectors.
        assert reg[0]["selectors"] == ["a9059cbb"]

    def test_selectors_overlap_with_onchain(self, tmp_path):
        # The registry selector derived from an ABI must match the on-chain
        # 4-byte selector, so selector_overlap actually fires (previously the
        # registry stored signature strings and overlap was always 0.0).
        abi = [
            {"type": "function", "name": "transfer",
             "inputs": [{"type": "address"}, {"type": "uint256"}]},
            {"type": "function", "name": "approve",
             "inputs": [{"type": "address"}, {"type": "uint256"}]},
        ]
        _make_foundry_artifact(tmp_path, "Token", "608060405200", abi)
        reg = _build_local_registry(tmp_path)
        onchain = [canon_selector(s) for s in ("0xa9059cbb", "0x095ea7b3")]
        assert selector_overlap(onchain, reg[0]["selectors"]) == 1.0

    def test_empty(self, tmp_path):
        assert _build_local_registry(tmp_path) == []


# ── comparison tests ──────────────────────────────────────────────────────


class TestCompareToRegistry:
    def test_exact_match(self):
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "abc123",
                "normHash": "abc123",
                "selectors": [],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry("abc123", "abc123", [], registry)
        assert clone == "Token"
        assert len(similar) == 1
        assert similar[0].matchType == "exact-bytecode"

    def test_normalised_match(self):
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "different",
                "normHash": "abc123",
                "selectors": [],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry("xxx", "abc123", [], registry)
        assert clone == "Token"
        assert similar[0].matchType == "normalised-bytecode"

    def test_selector_overlap_match(self):
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "aaa",
                "normHash": "bbb",
                "selectors": ["transfer(address,uint256)", "balanceOf(address)"],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry(
            "xxx", "yyy",
            ["transfer(address,uint256)", "balanceOf(address)", "approve(address,uint256)"],
            registry,
        )
        assert clone == ""
        assert len(similar) == 1
        assert similar[0].matchType == "selector-overlap"
        assert similar[0].similarity > 0.0

    def test_no_match(self):
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "aaa",
                "normHash": "bbb",
                "selectors": ["xxx"],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry("zzz", "yyy", ["qqq"], registry)
        assert clone == ""
        assert similar == []

    def test_exclude_self(self):
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "abc",
                "normHash": "abc",
                "selectors": [],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry(
            "abc", "abc", [], registry, exclude_label="Token"
        )
        assert clone == ""
        assert similar == []

    def test_empty_registry(self):
        clone, similar = _compare_to_registry("abc", "abc", [], [])
        assert clone == ""
        assert similar == []

    def test_selector_overlap_threshold(self):
        # Below 0.5 overlap → no match
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "aaa",
                "normHash": "bbb",
                "selectors": ["a", "b", "c", "d", "e"],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry(
            "xxx", "yyy", ["a"], registry,
        )
        assert similar == []


# ── confidence scoring tests ─────────────────────────────────────────────


class TestScoreConfidence:
    def test_exact_clone(self):
        matches = [SimilarityMatch(
            name="Token", matchType="exact-bytecode", similarity=1.0
        )]
        assert score_confidence("Token", matches) == 1.0

    def test_normalised_clone(self):
        matches = [SimilarityMatch(
            name="Token", matchType="normalised-bytecode", similarity=0.95
        )]
        score = score_confidence("Token", matches)
        assert score >= 0.9

    def test_selector_overlap(self):
        matches = [SimilarityMatch(
            name="Token", matchType="selector-overlap", similarity=0.7
        )]
        score = score_confidence("", matches)
        assert 0.0 < score < 1.0

    def test_no_matches(self):
        assert score_confidence("", []) == 0.0

    def test_clone_name_only(self):
        score = score_confidence("Token", [])
        assert score == 0.1

    def test_multiple_signals(self):
        matches = [
            SimilarityMatch(name="A", matchType="normalised-bytecode", similarity=0.95),
            SimilarityMatch(name="B", matchType="selector-overlap", similarity=0.8),
        ]
        score = score_confidence("A", matches)
        assert score >= 0.9


# ── orchestration tests ──────────────────────────────────────────────────


class TestRunSimilarityFingerprint:
    def test_empty_repo(self, tmp_path):
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []

    def test_with_foundry_clones(self, tmp_path):
        """Two identical artifacts → similarity detected."""
        bytecode = "608060405200"
        _make_foundry_artifact(tmp_path, "Token", bytecode)
        _make_foundry_artifact(tmp_path, "TokenClone", bytecode)

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        # Both artifacts compared; at least one should show similarity
        clones = [r for r in result if r.cloneOf]
        assert len(clones) >= 1

    def test_with_different_artifacts(self, tmp_path):
        """Two different artifacts → no clone."""
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        _make_foundry_artifact(tmp_path, "Vault", "608060405201ff")

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        # Different bytecodes — no exact clones
        exact_clones = [
            r for r in result
            if any(m.matchType == "exact-bytecode" for m in r.similarTo)
        ]
        assert exact_clones == []

    def test_with_addresses_skip_tools(self, tmp_path):
        """Addresses with skip_tools → entries created."""
        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xABCDEF"}}]}
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert len(result) == 1
        assert result[0].address == "0xABCDEF"

    def test_raw_output_saved(self, tmp_path):
        """Raw output saved when clones found."""
        bytecode = "608060405200"
        _make_foundry_artifact(tmp_path, "Token", bytecode)
        _make_foundry_artifact(tmp_path, "TokenClone", bytecode)

        out = tmp_path / "output"
        run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            output_dir=out, skip_tools=True,
        )
        raw = out / "raw"
        assert (raw / "artefact-similarity.txt").exists()

    def test_source_clone_detection(self, tmp_path):
        """Identical .sol files detected as clone group."""
        src = tmp_path / "src"
        src.mkdir()
        code = "contract Token { uint256 public x; }"
        (src / "Token.sol").write_text(code)
        (src / "TokenCopy.sol").write_text(code)

        out = tmp_path / "output"
        run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            output_dir=out, skip_tools=True,
        )
        raw = out / "raw"
        assert (raw / "source-clones.txt").exists()
        content = (raw / "source-clones.txt").read_text()
        assert "clone group" in content

    def test_classification_from_structural(self, tmp_path):
        """Classification pulled from 1.3.4 structural fingerprints."""
        scope = {"chains": [{"chainId": 1, "addresses": {"token": "0xABC"}}]}
        fingerprint = {
            "structuralFingerprints": [
                {"address": "0xABC", "classification": "erc20-token"}
            ]
        }
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint=fingerprint, environment={},
            skip_tools=True,
        )
        assert len(result) >= 1
        assert result[0].classification == "erc20-token"

    def test_selector_data_from_fingerprint(self, tmp_path):
        """Selector data from 1.3.2 is used for overlap comparison."""
        _make_foundry_artifact(
            tmp_path, "Token", "608060405200",
            abi=[
                {"type": "function", "name": "transfer",
                 "inputs": [{"type": "address"}, {"type": "uint256"}],
                 "outputs": [{"type": "bool"}]},
            ],
        )
        scope = {"chains": [{"chainId": 1, "addresses": {"token": "0xABC"}}]}
        fingerprint = {
            "selectorFingerprints": [
                {
                    "address": "0xABC",
                    "detectedSelectors": [
                        {"selector": "a9059cbb", "signatures": ["transfer(address,uint256)"]},
                    ],
                }
            ]
        }
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint=fingerprint, environment={},
            skip_tools=True,
        )
        assert len(result) >= 1

    def test_confidence_score_set(self, tmp_path):
        """Confidence score is populated in results."""
        bytecode = "608060405200"
        _make_foundry_artifact(tmp_path, "Token", bytecode)
        _make_foundry_artifact(tmp_path, "TokenClone", bytecode)

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        # At least one result should have a non-zero confidence
        scored = [r for r in result if r.confidenceScore > 0]
        assert len(scored) >= 1

    def test_source_field_populated(self, tmp_path):
        """Source field is always populated."""
        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xABC"}}]}
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=True,
        )
        for r in result:
            assert r.source != ""

    def test_metadata_stripped_clones(self, tmp_path):
        """Same code with different metadata → normalised match."""
        code = "608060405260" * 5
        meta1 = "a2646970667358" + "aa" * 3 + "000a"
        meta2 = "a2646970667358" + "bb" * 3 + "000a"
        _make_foundry_artifact(tmp_path, "Token", code + meta1)
        _make_foundry_artifact(tmp_path, "TokenV2", code + meta2)

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        norm_matches = [
            r for r in result
            if any(m.matchType == "normalised-bytecode" for m in r.similarTo)
        ]
        assert len(norm_matches) >= 1

    def test_single_artifact_no_comparison(self, tmp_path):
        """Single artifact → no cross-comparison results."""
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        # Single artifact, registry has 1 item, no cross-comparison
        assert result == []

    def test_hardhat_artifacts_included(self, tmp_path):
        """Hardhat artifacts are included in registry."""
        arts_dir = tmp_path / "artifacts" / "contracts" / "Token.sol"
        arts_dir.mkdir(parents=True)
        data = {
            "abi": [],
            "deployedBytecode": {"object": "608060405200"},
            "bytecode": {"object": "608060405200"},
        }
        (arts_dir / "Token.json").write_text(json.dumps(data))

        # Also add a Foundry artifact with same bytecode
        _make_foundry_artifact(tmp_path, "TokenClone", "608060405200")

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        clones = [r for r in result if r.cloneOf]
        assert len(clones) >= 1
