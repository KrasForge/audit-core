"""Tests for Phase 1.3.5 — Similarity & Clone Fingerprinting."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from audit_core.models import SimilarityMatch
from audit_core.phases.p1_fingerprinting import similarity_fingerprint as sfp
from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
    _build_local_registry,
    _compare_to_registry,
    _extract_addresses,
    _extract_bytecode_from_artifact,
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

    def test_out_of_scope_sources_do_not_reach_the_clone_bucket(self, tmp_path):
        """The two halves of this producer disagreed about what is first-party.

        `is_vendored_artefact` has dropped vendored and test trees since #3558,
        while the source half dropped nothing — so one run compared 11
        first-party artefacts against 42 source files, the extra 22 being a
        PancakeSwap V2 mock tree already listed in `scope.outOfScope`. Two
        normalised-identical mocks there are emitted as a confidence-1.0
        `source-clone` finding about code nobody is auditing. (#3691)
        """
        contracts = tmp_path / "contracts"
        (contracts / "test").mkdir(parents=True)
        (contracts / "Real.sol").write_text("contract Real {}")
        (contracts / "test" / "MockA.sol").write_text("contract P { }")
        (contracts / "test" / "MockB.sol").write_text("contract P { }")

        assert len(_find_solidity_sources(tmp_path)) == 3
        scope = {"outOfScope": [
            "contracts/test/MockA.sol", "contracts/test/MockB.sol",
        ]}
        kept = _find_solidity_sources(tmp_path, scope)
        assert [p.name for p in kept] == ["Real.sol"]

        # …and the whole clone group they would have formed is gone with them.
        res = run_similarity_fingerprint(
            tmp_path, scope, {}, {}, output_dir=None, skip_tools=True,
        )
        assert res == []

        # A scope that names the entire tree must not empty the corpus: that
        # would turn "nothing was compared" into a clean-looking [].
        all_out = {"outOfScope": ["contracts"]}
        assert len(_find_solidity_sources(tmp_path, all_out)) == 3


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
        assert len(similar) == 1
        assert similar[0].matchType == "selector-overlap"
        assert similar[0].similarity > 0.0
        # A selector-overlap relation names the other side too. The branch used
        # to leave `cloneOf` empty while still emitting the entry, and
        # `SimilarityFingerprint` names the subject nowhere but free-text notes
        # — so 14 of 41 entries on the Mochi run were relations with neither
        # side readable, and the two genuine ~99% clone pairs were among
        # them. (#3558)
        assert clone == "Token"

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
        # Long enough to clear `_MIN_CLONE_CODE_SIZE`: below that floor a
        # matching normHash is two library stubs agreeing because neither has
        # deployed code, not a clone. (#3558)
        code = "608060405260" * 30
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


# ── #1771 regression tests ────────────────────────────────────────────────


class TestExtractBytecodeHardhatStringShape:
    """MEDIUM #1771: Hardhat artefacts store bytecode as hex *strings*."""

    def _write(self, tmp_path: Path, data: dict) -> Path:
        art = tmp_path / "Token.json"
        art.write_text(json.dumps(data))
        return art

    def test_deployed_bytecode_string(self, tmp_path):
        # hh-sol-artifact-1 shape: deployedBytecode is a plain hex string.
        art = self._write(
            tmp_path,
            {"deployedBytecode": "0x608060405200", "bytecode": "0x60ff"},
        )
        assert _extract_bytecode_from_artifact(art) == "0x608060405200"

    def test_bytecode_string_fallback(self, tmp_path):
        # No deployedBytecode key at all → fall back to the creation-bytecode
        # string (mirrors the dict-path fallback to the "bytecode" key).
        art = self._write(tmp_path, {"bytecode": "0x608060405201"})
        assert _extract_bytecode_from_artifact(art) == "0x608060405201"

    def test_foundry_dict_shape_unchanged(self, tmp_path):
        art = self._write(
            tmp_path,
            {"deployedBytecode": {"object": "0x6080"}},
        )
        assert _extract_bytecode_from_artifact(art) == "0x6080"

    def test_hardhat_registry_and_clone_detection(self, tmp_path):
        # Before the fix, a Hardhat-only project yielded an empty registry and
        # no clone detection ran. Two identical Hardhat artefacts must now be
        # picked up and compared.
        for name in ("Token", "TokenClone"):
            arts_dir = tmp_path / "artifacts" / "contracts" / f"{name}.sol"
            arts_dir.mkdir(parents=True)
            (arts_dir / f"{name}.json").write_text(json.dumps({
                "_format": "hh-sol-artifact-1",
                "abi": [],
                "bytecode": "0x608060405200",
                "deployedBytecode": "0x608060405200",
            }))
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 2
        assert all(e["bytecodeHash"] for e in reg)

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        clones = [r for r in result if r.cloneOf]
        assert len(clones) >= 1


class TestNonDictAbiElement:
    """LOW #1771: a non-dict ABI element must degrade, not raise."""

    def test_null_abi_element(self, tmp_path):
        art = _make_foundry_artifact(
            tmp_path, "Token", "608060405200",
            abi=[None, "foo", {"type": "function", "name": "transfer",
                               "inputs": [{"type": "address"}]}],
        )
        assert art.exists()
        # Must not raise AttributeError; the one valid function still parses.
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 1
        assert len(reg[0]["selectors"]) == 1

    def test_non_dict_input_element(self, tmp_path):
        _make_foundry_artifact(
            tmp_path, "Token", "608060405200",
            abi=[{"type": "function", "name": "f", "inputs": [None, "x"]}],
        )
        # Non-dict input entries are skipped, not fatal.
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 1
        assert len(reg[0]["selectors"]) == 1


class TestCborLengthGuard:
    """LOW #1771: meta_len + 4 > len(raw) must not slice past the start."""

    def test_over_length_returns_raw(self):
        # 12 hex chars; trailing 2 bytes ("0005") decode to meta_len=10 hex
        # chars, so meta_len < len(raw) (old guard passes) BUT meta_len + 4 =
        # 14 > 12, so raw[:-14] slices to "". The old guard returned "" (and
        # normHash was silently dropped); the fixed guard returns raw.
        raw = "aabbccdd0005"
        assert len(raw) == 12
        assert int(raw[-4:], 16) * 2 == 10  # meta_len < len(raw)
        assert strip_cbor_metadata(raw) == raw
        # normalised hash must not be silently dropped to ""
        assert normalised_bytecode_hash(raw) != ""

    def test_exact_boundary_returns_raw(self):
        # meta_len + 4 == len(raw) → stripping everything yields "" ; reject.
        # raw of 8 chars, last 2 bytes "0002" → meta_len = 4, 4 + 4 == 8.
        raw = "aabb0002"
        assert strip_cbor_metadata(raw) == raw

    def test_valid_metadata_still_stripped(self):
        # Regression guard: a well-formed block is still stripped.
        code = "608060405260" * 5
        full = code + "a2646970667358" + "00" * 3 + "000a"
        assert strip_cbor_metadata(full) == code


class TestSourceCloneStructuredEntries:
    """LOW #1771: source-clone groups must surface as structured entries."""

    def test_source_clone_emits_fingerprint_entry(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        code = "contract Token { uint256 public x; }"
        (src / "Token.sol").write_text(code)
        (src / "TokenCopy.sol").write_text(code)

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        src_clones = [
            r for r in result
            if any(m.matchType == "source-clone" for m in r.similarTo)
        ]
        assert len(src_clones) == 1
        entry = src_clones[0]
        assert entry.cloneOf.endswith("Token.sol")
        assert entry.confidenceScore == 1.0
        assert entry.source == "local-source"

    def test_no_source_clone_no_entry(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A { uint256 a; }")
        (src / "B.sol").write_text("contract B { uint256 b; }")
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []


class TestSelectorSetCaching:
    """LOW #1771: cached selector sets must not change comparison results."""

    def test_registry_carries_cached_set(self, tmp_path):
        abi = [
            {"type": "function", "name": "transfer",
             "inputs": [{"type": "address"}, {"type": "uint256"}]},
        ]
        _make_foundry_artifact(tmp_path, "Token", "608060405200", abi)
        reg = _build_local_registry(tmp_path)
        assert reg[0]["_selectorSet"] == set(reg[0]["selectors"])

    def test_compare_without_cached_set(self):
        # A manually-assembled registry (no _selectorSet) must still work.
        registry = [
            {
                "label": "Token",
                "bytecodeHash": "aaa",
                "normHash": "bbb",
                "selectors": ["a", "b", "c"],
                "codeSize": 100,
                "source": "foundry",
            }
        ]
        clone, similar = _compare_to_registry(
            "xxx", "yyy", ["a", "b", "c"], registry,
        )
        assert len(similar) == 1
        assert similar[0].matchType == "selector-overlap"


# ── #2655 regression tests ────────────────────────────────────────────────


def _fake_run(recorder: list, code: str = "0x608060405200"):
    """A ``run`` stand-in: ``cast code`` returns *code*, everything else fails."""
    def _run(cmd, cwd=None, timeout=None, **kwargs):
        recorder.append(list(cmd))
        if list(cmd[:2]) == ["cast", "code"]:
            return subprocess.CompletedProcess(cmd, 0, code + "\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "")
    return _run


class TestOnChainLayerUsesScopeRpcUrl:
    """#2655: the RPC came from environment["rpcEndpoints"], a key no producer
    writes, so ``if has_cast and default_rpc`` was never true and the whole
    on-chain sub-layer never ran — every address-based audit silently got a
    selector-only verdict with bytecodeHash="" and codeSize=0."""

    def test_extract_addresses_carries_rpc_url(self):
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"vault": "0xAAA"},
                },
                {"chainId": 10, "rpcUrl": "https://op.example",
                 "addresses": ["0xBBB"]},
            ]
        }
        entries = _extract_addresses(scope)
        assert [e["rpcUrl"] for e in entries] == [
            "https://eth.example", "https://op.example",
        ]

    def test_non_dict_chain_entry_degrades(self):
        # A malformed chains[] element must not raise out of the phase.
        scope = {"chains": [None, "junk", {"chainId": 1,
                                           "addresses": {"v": "0xAAA"}}]}
        assert len(_extract_addresses(scope)) == 1

    def test_bytecode_fetched_from_scope_rpc(self, tmp_path, monkeypatch):
        calls: list[list[str]] = []
        monkeypatch.setattr(sfp, "which", lambda name: name == "cast")
        monkeypatch.setattr(sfp, "run", _fake_run(calls))

        scope = {"chains": [{
            "chainId": 1,
            "rpcUrl": "https://eth.example",
            "addresses": {"vault": "0xAAA"},
        }]}
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=False,
        )
        assert len(result) == 1
        # Before the fix: bytecodeHash "" and codeSize 0 for every address.
        assert result[0].bytecodeHash != ""
        assert result[0].codeSize == 6
        assert ["cast", "code", "0xAAA", "--rpc-url",
                "https://eth.example"] in calls

    def test_environment_rpc_endpoints_still_honoured(self, tmp_path, monkeypatch):
        # The legacy key remains a fallback for a hand-written environment.
        calls: list[list[str]] = []
        monkeypatch.setattr(sfp, "which", lambda name: name == "cast")
        monkeypatch.setattr(sfp, "run", _fake_run(calls))

        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xAAA"}}]}
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={},
            environment={"rpcEndpoints": ["https://legacy.example"]},
            skip_tools=False,
        )
        assert result[0].bytecodeHash != ""
        assert ["cast", "code", "0xAAA", "--rpc-url",
                "https://legacy.example"] in calls


# ── #2874 regression tests ────────────────────────────────────────────────


class TestLineCommentInsideStringLiteral:
    """#2874: ``//`` inside a string literal (an ``ipfs://`` base URI) made the
    comment regex delete the rest of that line, so two token contracts
    differing only in that URI hashed equal and were reported as a
    confidence-1.0 source clone."""

    _SRC = (
        "contract T {\n"
        '  string public constant BASE_URI = "ipfs://QmAAAAAAAA";\n'
        "  uint x;\n"
        "}"
    )

    def test_uri_and_line_remainder_preserved(self):
        norm = normalise_source(self._SRC)
        assert 'BASE_URI = "ipfs://QmAAAAAAAA";' in norm
        assert "uint x;" in norm

    def test_differing_uris_hash_differently(self):
        other = self._SRC.replace("QmAAAAAAAA", "QmBBBBBBBB")
        assert source_hash(self._SRC) != source_hash(other)

    def test_real_comment_after_a_string_still_stripped(self):
        src = 'contract T { string s = "https://x"; // secret note\n uint y; }'
        norm = normalise_source(src)
        assert "secret note" not in norm
        assert '"https://x";' in norm
        assert "uint y;" in norm

    def test_escaped_quote_does_not_leak_string_state(self):
        src = 'contract T { string s = "a\\"b"; // note\n uint y; }'
        norm = normalise_source(src)
        assert "note" not in norm
        assert "uint y;" in norm

    def test_unterminated_quote_does_not_swallow_file(self):
        # A newline closes the literal state, so a stray quote cannot make the
        # rest of the file look like one string.
        src = 'contract T { string s = "oops;\n uint y; }'
        assert "uint y;" in normalise_source(src)

    def test_block_comment_still_stripped_and_separates_tokens(self):
        assert normalise_source("uint/*c*/x;") == "uint x;"

    def test_no_false_source_clone_for_differing_uris(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "TokenA.sol").write_text(self._SRC)
        (src / "TokenB.sol").write_text(
            self._SRC.replace("QmAAAAAAAA", "QmBBBBBBBB")
        )
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []


# ── #2879 regression tests ────────────────────────────────────────────────


def _make_lib_tree(tmp_path: Path) -> None:
    """A Foundry layout with first-party src/ and a vendored lib/ tree."""
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / "Vault.sol").write_text("contract Vault { uint a; }")
    dep = tmp_path / "lib" / "forge-std" / "src"
    dep.mkdir(parents=True)
    (dep / "Test.sol").write_text("contract Test { uint t; }")
    # Foundry vendors nested copies of the same dependency.
    nested = tmp_path / "lib" / "openzeppelin-contracts" / "lib" / "forge-std" / "src"
    nested.mkdir(parents=True)
    (nested / "Test.sol").write_text("contract Test { uint t; }")


class TestFirstPartySourcesOnly:
    """#2879: ``lib/`` was walked despite the docstring and sorts before
    ``src/``, so diffyscan compared the deployed contract against
    forge-std/Test.sol and slither-simil burned its 5-file budget on
    dependencies — and Foundry's nested vendored copies were emitted as
    confidence-1.0 source clones."""

    def test_lib_not_scanned(self, tmp_path):
        _make_lib_tree(tmp_path)
        sols = _find_solidity_sources(tmp_path)
        assert [p.name for p in sols] == ["Vault.sol"]

    def test_vendored_duplicates_are_not_source_clones(self, tmp_path):
        _make_lib_tree(tmp_path)
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []

    def test_diffyscan_targets_first_party_source(self, tmp_path, monkeypatch):
        _make_lib_tree(tmp_path)
        configs: list[dict] = []

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            if list(cmd[:2]) == ["cast", "code"]:
                return subprocess.CompletedProcess(cmd, 0, "0x608060405200\n", "")
            if cmd and cmd[0] == "diffyscan":
                # The config is deleted once the run returns, so read it here.
                configs.append(json.loads(Path(cmd[2]).read_text()))
            return subprocess.CompletedProcess(cmd, 1, "", "")

        monkeypatch.setattr(
            sfp, "which", lambda name: name in ("cast", "diffyscan")
        )
        monkeypatch.setattr(sfp, "run", _run)

        scope = {"chains": [{
            "chainId": 1,
            "rpcUrl": "https://eth.example",
            "addresses": {"vault": "0xAAA"},
        }]}
        run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=False,
        )
        assert len(configs) == 1
        # Before the fix this named lib/forge-std/src/Test.sol — a guaranteed
        # meaningless "deployed != source" verdict.
        target = next(iter(configs[0]["contracts"].values()))
        assert target.endswith("src/Vault.sol")


# ── #2883 regression tests ────────────────────────────────────────────────


def _make_hardhat_artifact(
    tmp_path: Path, name: str, bytecode: str, abi: list | None = None,
) -> Path:
    arts = tmp_path / "artifacts" / "contracts" / f"{name}.sol"
    arts.mkdir(parents=True, exist_ok=True)
    art = arts / f"{name}.json"
    data: dict = {
        "_format": "hh-sol-artifact-1",
        "deployedBytecode": bytecode,
        "bytecode": bytecode,
    }
    if abi is not None:
        data["abi"] = abi
    art.write_text(json.dumps(data))
    return art


class TestSameContractTwoToolchains:
    """#2883: self-exclusion keyed on the artefact *path*, so the Foundry and
    Hardhat builds of one contract were two registry entries and each was
    reported as a 0.95-confidence ``normalised-bytecode`` clone of the other —
    a clone verdict where nothing was cloned."""

    _CODE = "608060405260" * 5

    def _build_hybrid(self, tmp_path: Path) -> None:
        meta_f = "a2646970667358" + "aa" * 3 + "000a"
        meta_h = "a2646970667358" + "bb" * 3 + "000a"
        _make_foundry_artifact(tmp_path, "Token", self._CODE + meta_f, abi=[])
        _make_hardhat_artifact(
            tmp_path, "Token", "0x" + self._CODE + meta_h, abi=[],
        )

    def test_registry_folds_the_duplicate_build(self, tmp_path):
        self._build_hybrid(tmp_path)
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 1
        assert reg[0]["contract"] == "Token"
        # The alternate artefact path is kept, not discarded.
        assert any("artifacts" in p for p in reg[0]["alsoBuiltAs"])

    def test_no_self_clone_reported(self, tmp_path):
        self._build_hybrid(tmp_path)
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []

    def test_same_name_different_code_still_compared(self, tmp_path):
        # Over-suppression guard: two genuinely different contracts that happen
        # to share a name must stay separate registry entries.
        _make_foundry_artifact(tmp_path, "Token", "608060405200", abi=[])
        _make_hardhat_artifact(tmp_path, "Token", "0x608060405201", abi=[])
        reg = _build_local_registry(tmp_path)
        assert len(reg) == 2

    def test_distinct_contracts_still_clone_matched(self, tmp_path):
        # Over-suppression guard: a real clone between differently-named
        # contracts is still reported.
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        _make_foundry_artifact(tmp_path, "TokenClone", "608060405200")
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert [r for r in result if r.cloneOf]


# ── #2886 regression tests ────────────────────────────────────────────────


_ERC20_ABI = [
    {"type": "function", "name": "transfer",
     "inputs": [{"type": "address"}, {"type": "uint256"}]},
    {"type": "function", "name": "approve",
     "inputs": [{"type": "address"}, {"type": "uint256"}]},
    {"type": "function", "name": "balanceOf",
     "inputs": [{"type": "address"}]},
]


class TestSelfComparisonCaps:
    """#2886: the O(n²) self-comparison appended an uncapped ``similarTo``
    list, so a selector-similar cluster of build artefacts produced
    quadratically many matches (1200 artefacts → 1.4M matches → a 199 MB
    fingerprint.json every later phase re-reads)."""

    def test_matches_capped_and_truncation_recorded(self, tmp_path):
        for i in range(40):
            _make_foundry_artifact(
                tmp_path, f"Mock{i}", f"60806040{i:04x}", _ERC20_ABI,
            )
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert len(result) == 40
        for r in result:
            # Before the fix each entry carried all 39 pairwise matches.
            assert len(r.similarTo) == 25
            assert r.selectorOverlap["matchesTruncated"] == 14
            assert "similarTo capped" in r.notes

    def test_selector_scan_skipped_above_registry_cap(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sfp, "_MAX_SELECTOR_OVERLAP_ARTEFACTS", 2)
        _make_foundry_artifact(tmp_path, "A", "608060405200", _ERC20_ABI)
        _make_foundry_artifact(tmp_path, "B", "608060405200", _ERC20_ABI)
        _make_foundry_artifact(tmp_path, "C", "608060405201", _ERC20_ABI)

        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        # A/B still match on bytecode hash; C's selector-only match is dropped.
        assert len(result) == 2
        for r in result:
            assert all(m.matchType == "exact-bytecode" for m in r.similarTo)
            # A comparison that did not fully run must say so.
            assert "selector-overlap comparison skipped" in r.notes
            assert r.selectorOverlap["selectorComparisonSkipped"] is True

    def test_skip_recorded_even_when_nothing_matched(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sfp, "_MAX_SELECTOR_OVERLAP_ARTEFACTS", 1)
        _make_foundry_artifact(tmp_path, "A", "608060405200", _ERC20_ABI)
        _make_foundry_artifact(tmp_path, "B", "608060405201", _ERC20_ABI)

        out = tmp_path / "output"
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            output_dir=out, skip_tools=True,
        )
        # "empty ≠ clean": a half-run comparison must not look like a clean one.
        assert len(result) == 1
        assert "selector-overlap comparison skipped" in result[0].notes
        raw = (out / "raw" / "artefact-similarity.txt").read_text()
        assert "skipped" in raw

    def test_cap_keeps_the_strongest_matches(self):
        matches = [
            SimilarityMatch(name=f"m{i}", matchType="selector-overlap",
                            similarity=0.5)
            for i in range(30)
        ]
        matches.append(SimilarityMatch(
            name="clone", matchType="exact-bytecode", similarity=1.0,
        ))
        kept, dropped = sfp._cap_matches(matches)
        assert dropped == 6
        assert kept[0].matchType == "exact-bytecode"


# ── #3109 regression tests ────────────────────────────────────────────────


class TestArtefactFilterKeepsDebugNamedContracts:
    """#3109: the ``.dbg.json`` exclusion was the substring test ``"debug" in
    p.name.lower()`` over the whole filename, so legitimately named contracts
    were silently removed from the clone registry."""

    def test_debug_named_contracts_are_kept(self, tmp_path):
        # DebugToken.json and SafeCastDebugger.json used to vanish from the
        # registry, so a DebugToken that is a byte-identical copy of an upstream
        # contract was never flagged as a clone. (#3109)
        for name in ("DebugToken", "Vault", "SafeCastDebugger"):
            _make_foundry_artifact(tmp_path, name, "608060405200")
        names = [p.name for p in _find_foundry_artifacts(tmp_path)]
        assert names == [
            "DebugToken.json", "SafeCastDebugger.json", "Vault.json",
        ]

    def test_hardhat_debug_named_contract_is_kept(self, tmp_path):
        # The Hardhat finder carried the same substring test. (#3109)
        _make_hardhat_artifact(tmp_path, "DebugToken", "0x608060405200")
        assert [p.name for p in _find_hardhat_artifacts(tmp_path)] == [
            "DebugToken.json",
        ]

    def test_dbg_sidecar_still_skipped(self, tmp_path):
        # Over-suppression guard: the real Hardhat debug sidecar must still go.
        out = tmp_path / "out" / "Token.sol"
        out.mkdir(parents=True)
        (out / "Token.json").write_text(json.dumps({"abi": []}))
        (out / "Token.dbg.json").write_text("{}")
        assert [p.name for p in _find_foundry_artifacts(tmp_path)] == [
            "Token.json",
        ]

    def test_repo_below_a_cache_directory_is_still_scanned(self, tmp_path):
        # ``"cache" in p.parts`` tested the *absolute* path, so a repo checked
        # out below any directory named ``cache`` lost its entire registry —
        # no clone comparison at all, reported as a clean result. (#3109)
        repo = tmp_path / "cache" / "repo"
        _make_foundry_artifact(repo, "Vault", "608060405200")
        assert [p.name for p in _find_foundry_artifacts(repo)] == ["Vault.json"]

    def test_debug_named_clone_is_detected(self, tmp_path):
        # End to end: the dropped artefact means a real clone goes unreported.
        _make_foundry_artifact(tmp_path, "DebugToken", "608060405200")
        _make_foundry_artifact(tmp_path, "Upstream", "608060405200")
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert [r for r in result if r.cloneOf]


# ── #3112 regression tests ────────────────────────────────────────────────


class TestBuildInfoDumpsNotIngested:
    """#3112: the finders returned the toolchains' ``build-info/*.json`` solc
    dumps, which ``_build_local_registry`` then fully read + ``json.loads``-ed
    (50-500 MB each on a mid-size project) only to discard for having no
    top-level bytecode key."""

    def test_foundry_build_info_skipped(self, tmp_path):
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        bi = tmp_path / "out" / "build-info"
        bi.mkdir(parents=True)
        (bi / "deadbeef.json").write_text(json.dumps({"solcVersion": "0.8.24"}))
        assert [p.name for p in _find_foundry_artifacts(tmp_path)] == [
            "Token.json",
        ]

    def test_hardhat_build_info_skipped_in_artifacts_fallback(self, tmp_path):
        # paths.sources = "./src" → artifacts/contracts is absent, the fallback
        # selects artifacts/, and the rglob walked into build-info/. (#3112)
        d = tmp_path / "artifacts" / "src" / "Token.sol"
        d.mkdir(parents=True)
        (d / "Token.json").write_text(json.dumps({"abi": []}))
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        (bi / "deadbeef.json").write_text(json.dumps({"solcVersion": "0.8.24"}))
        assert [p.name for p in _find_hardhat_artifacts(tmp_path)] == [
            "Token.json",
        ]

    def test_repo_below_a_build_info_directory_is_still_scanned(self, tmp_path):
        # The skip is matched relative to the artefact root, so it cannot repeat
        # the absolute-path mistake the "cache" test made. (#3109, #3112)
        repo = tmp_path / "build-info" / "repo"
        _make_foundry_artifact(repo, "Vault", "608060405200")
        assert [p.name for p in _find_foundry_artifacts(repo)] == ["Vault.json"]

    def test_build_info_never_parsed_into_registry(self, tmp_path):
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        bi = tmp_path / "out" / "build-info"
        bi.mkdir(parents=True)
        (bi / "deadbeef.json").write_text(json.dumps({"solcVersion": "0.8.24"}))
        reg = _build_local_registry(tmp_path)
        assert [e["contract"] for e in reg] == ["Token"]


# ── #3113 regression tests ────────────────────────────────────────────────


class TestChainsIsNotAList:
    """#3113: ``_extract_addresses`` iterated ``scope["chains"]`` with no guard
    that it is a list, so a scope.json carrying a non-iterable shape raised
    TypeError out of the orchestrator and phase 1.3.5 produced nothing."""

    def test_non_iterable_chains_degrades(self):
        # A hand-edited scope.json with a scalar ``chains`` aborted the whole
        # phase instead of degrading to "no on-chain targets". (#3113)
        assert _extract_addresses({"chains": 1}) == []

    def test_chain_id_keyed_map_degrades(self):
        # The map-keyed-by-chain-id shape is not understood, but it must
        # degrade rather than raise. (#3113)
        scope = {"chains": {"1": {"addresses": {"vault": "0xAAA"}}}}
        assert _extract_addresses(scope) == []

    def test_well_formed_chains_still_extracted(self):
        # Over-suppression guard: the real shape still yields its addresses.
        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xAAA"}}]}
        assert len(_extract_addresses(scope)) == 1

    def test_phase_survives_non_iterable_chains(self, tmp_path):
        result = run_similarity_fingerprint(
            tmp_path, scope={"chains": 1}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []


# ── #3117 regression tests ────────────────────────────────────────────────


_IERC20_ABI = [
    {"type": "function", "name": n, "inputs": [{"type": "address"}]}
    for n in ("transfer", "approve", "balanceOf", "allowance", "totalSupply",
              "transferFrom")
]


class TestInterfaceArtefactsAreNotCloneCandidates:
    """#3117: an interface/abstract artefact's ``deployedBytecode`` is the
    *truthy* string "0x", so ``if not bc: continue`` did not filter it — it
    entered the registry with bytecodeHash=""/codeSize=0 but a full selector
    set and then matched its own implementation on selector overlap."""

    def _build(self, tmp_path):
        _make_foundry_artifact(tmp_path, "IERC20", "0x", _IERC20_ABI)
        _make_foundry_artifact(
            tmp_path, "Token", "0x" + "60" * 120,
            _IERC20_ABI + [{"type": "function", "name": "mint", "inputs": []}],
        )

    def test_interface_not_registered(self, tmp_path):
        # The IERC20 entry carried bytecodeHash="" and codeSize=0 — an artefact
        # with no deployed code says nothing about cloning. (#3117)
        self._build(tmp_path)
        reg = _build_local_registry(tmp_path)
        assert [e["contract"] for e in reg] == ["Token"]

    def test_no_selector_match_against_own_interface(self, tmp_path):
        # Token was reported as 0.8571 selector-overlap similar to its own
        # IERC20 declaration, at confidenceScore 0.6857 — a "resembles a known
        # contract" hit that costs an auditor as much as a missed bug. (#3117)
        self._build(tmp_path)
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []

    def test_real_selector_clone_still_detected(self, tmp_path):
        # Over-suppression guard: two contracts that both have deployed code
        # and overlapping selectors are still matched.
        _make_foundry_artifact(tmp_path, "TokenA", "0x" + "60" * 120,
                               _IERC20_ABI)
        _make_foundry_artifact(tmp_path, "TokenB", "0x" + "61" * 120,
                               _IERC20_ABI)
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert [
            r for r in result
            if any(m.matchType == "selector-overlap" for m in r.similarTo)
        ]


# ── #3120 regression tests ────────────────────────────────────────────────


class TestEtherscanSourceFormats:
    """#3120: only the standard-json ``sources`` shape was implemented, so
    Etherscan's legacy multi-file map hit the dict branch, found no ``sources``
    key and returned [] having written nothing and warned nobody."""

    def test_legacy_multifile_map_written(self, tmp_path):
        # Nothing reached disk, so the clone comparison found no local source
        # for the address and reported no source-clone match — a silent false
        # negative indistinguishable from a clean result. (#3120)
        payload = json.dumps({
            "Vault.sol": {"content": "contract V {}"},
            "lib/Lib.sol": {"content": "library L {}"},
        })
        written = _write_etherscan_source_to_disk(tmp_path, "Vault", payload)
        assert sorted(written) == ["src/Vault.sol", "src/lib/Lib.sol"]
        assert (tmp_path / "src" / "Vault.sol").read_text() == "contract V {}"

    def test_legacy_multifile_map_confines_path_traversal(self, tmp_path):
        # The legacy branch gets the same src/ confinement as the tested one.
        payload = json.dumps({
            "Vault.sol": {"content": "contract V {}"},
            "../evil_escape.sol": {"content": "PWNED"},
        })
        written = _write_etherscan_source_to_disk(tmp_path, "Vault", payload)
        assert written == ["src/Vault.sol"]
        assert not (tmp_path / "evil_escape.sol").exists()

    def test_standard_json_still_written(self, tmp_path):
        payload = json.dumps({
            "language": "Solidity",
            "sources": {"contracts/Vault.sol": {"content": "contract V {}"}},
        })
        written = _write_etherscan_source_to_disk(tmp_path, "Vault", payload)
        assert written == ["src/contracts/Vault.sol"]

    def test_double_braced_standard_json_written(self, tmp_path):
        # Format 3 of the docstring: Etherscan wraps the JSON in extra braces.
        inner = json.dumps({
            "language": "Solidity",
            "sources": {"Vault.sol": {"content": "contract V {}"}},
        })
        written = _write_etherscan_source_to_disk(
            tmp_path, "Vault", "{" + inner + "}",
        )
        assert written == ["src/Vault.sol"]

    def test_plain_solidity_string_written(self, tmp_path):
        written = _write_etherscan_source_to_disk(
            tmp_path, "Vault", "contract Vault {}",
        )
        assert written == ["src/Vault.sol"]
        assert (tmp_path / "src" / "Vault.sol").exists()

    def test_unrecognised_json_object_writes_nothing(self, tmp_path):
        # A JSON object that is neither shape must degrade to "nothing
        # written", never raise or write a bogus .sol.
        written = _write_etherscan_source_to_disk(
            tmp_path, "Vault", json.dumps({"language": "Solidity"}),
        )
        assert written == []


# ── #3137 regression tests ────────────────────────────────────────────────


class TestEtherscanSourceKeyNamesNoFile:
    """#3137: a ``sources`` key that resolves to ``src/`` itself passed the
    ``is_relative_to(src_root)`` containment check — a path is relative to
    itself — and ``write_text`` then targeted a directory, raising an uncaught
    IsADirectoryError out of the p1.3.5 orchestrator: fingerprint.json was never
    written and the whole phase was lost."""

    @staticmethod
    def _payload(key: str) -> str:
        return json.dumps({
            "language": "Solidity",
            "sources": {
                key: {"content": "junk"},
                "Vault.sol": {"content": "contract V {}"},
            },
        })

    def test_empty_key_does_not_abort_the_phase(self, tmp_path):
        # An adversarial verified-source payload with a "" key aborted phase
        # 1.3.5 outright; the good sibling file must still land. (#3137)
        written = _write_etherscan_source_to_disk(
            tmp_path, "Vault", self._payload(""),
        )
        assert written == ["src/Vault.sol"]

    def test_dot_keys_do_not_abort_the_phase(self, tmp_path):
        # "." and "./" resolve to src/ exactly as "" does. (#3137)
        for key in (".", "./"):
            repo = tmp_path / f"repo{key.strip('./') or 'dot'}{len(key)}"
            repo.mkdir()
            written = _write_etherscan_source_to_disk(
                repo, "Vault", self._payload(key),
            )
            assert written == ["src/Vault.sol"]

    def test_trailing_slash_key_writes_no_bogus_file(self, tmp_path):
        # ``{"contracts/": …}`` produced ['src/contracts', 'src/Vault.sol'] — a
        # *file* named ``contracts`` where a directory was meant, which then
        # broke any later ``contracts/Foo.sol`` key with NotADirectoryError.
        # (#3137)
        written = _write_etherscan_source_to_disk(
            tmp_path, "Vault", self._payload("contracts/"),
        )
        assert written == ["src/Vault.sol"]
        assert not (tmp_path / "src" / "contracts").is_file()

    def test_unwritable_key_skipped_not_fatal(self, tmp_path):
        # An existing directory sitting where a .sol file should go must be one
        # skipped key, not a dead phase. (#3137)
        (tmp_path / "src" / "Locked.sol").mkdir(parents=True)
        payload = json.dumps({
            "language": "Solidity",
            "sources": {
                "Locked.sol": {"content": "contract L {}"},
                "Vault.sol": {"content": "contract V {}"},
            },
        })
        written = _write_etherscan_source_to_disk(tmp_path, "Vault", payload)
        assert written == ["src/Vault.sol"]

    def test_nested_real_paths_still_written(self, tmp_path):
        # Over-suppression guard: legitimate nested keys are unaffected.
        payload = json.dumps({
            "language": "Solidity",
            "sources": {"contracts/core/Vault.sol": {"content": "contract V {}"}},
        })
        written = _write_etherscan_source_to_disk(tmp_path, "Vault", payload)
        assert written == ["src/contracts/core/Vault.sol"]


# ── #3139 regression tests ────────────────────────────────────────────────


class TestDiffyscanTempConfigLocation:
    """#3139: the diffyscan config was created with ``dir=str(repo)`` — inside
    the audited repository — and outside the try block, so a read-only checkout
    raised PermissionError straight out of ``run_similarity_fingerprint`` and
    aborted phase 1.3.5, while a writable one got a stray tmpXXXX.json in its
    root for the length of the run."""

    def test_config_is_not_written_into_the_audited_repo(self, tmp_path, monkeypatch):
        # A stray tmpXXXX.json in the repo root is visible to ``git status`` and
        # to any other detector walking the tree. (#3139)
        seen: list[str] = []

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            seen.append(cmd[2])
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        monkeypatch.setattr(sfp, "which", lambda name: True)
        monkeypatch.setattr(sfp, "run", _run)
        sfp._run_diffyscan(tmp_path, "0xAAA", "src/V.sol", "https://x", None)
        assert len(seen) == 1
        assert not Path(seen[0]).is_relative_to(tmp_path)

    def test_unwritable_temp_dir_degrades(self, tmp_path, monkeypatch):
        # On a read-only mount (a normal way to guarantee an audit cannot mutate
        # its target) the OSError propagated out and killed the phase; every
        # other tool wrapper here degrades instead. (#3139)
        import tempfile as _tempfile

        def _boom(*args, **kwargs):
            raise PermissionError(13, "Read-only file system")

        monkeypatch.setattr(sfp, "which", lambda name: True)
        monkeypatch.setattr(_tempfile, "NamedTemporaryFile", _boom)
        monkeypatch.setattr(
            sfp, "run",
            lambda *a, **k: subprocess.CompletedProcess(["x"], 0, "", ""),
        )
        compared, reason = sfp._run_diffyscan(
            tmp_path, "0xAAA", "src/V.sol", "https://x", None,
        )
        assert compared is False
        assert "config could not be written" in reason

    def test_phase_survives_unwritable_repo(self, tmp_path, monkeypatch):
        # End to end: the whole of phase 1.3.5 used to be lost. (#3139)
        import tempfile as _tempfile

        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { uint a; }")

        def _boom(*args, **kwargs):
            raise PermissionError(13, "Read-only file system")

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            if list(cmd[:2]) == ["cast", "code"]:
                return subprocess.CompletedProcess(cmd, 0, "0x608060405200\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        monkeypatch.setattr(
            sfp, "which", lambda name: name in ("cast", "diffyscan"),
        )
        monkeypatch.setattr(sfp, "run", _run)
        monkeypatch.setattr(_tempfile, "NamedTemporaryFile", _boom)

        scope = {"chains": [{
            "chainId": 1,
            "rpcUrl": "https://eth.example",
            "addresses": {"vault": "0xAAA"},
        }]}
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=False,
        )
        assert [r for r in result if r.address == "0xAAA"]


# ── #3248 regression tests ────────────────────────────────────────────────


class TestScoreConfidenceDocMatchesImplementation:
    """#3248: the docstring promised "Normalised clone → 0.9" and "multiple weak
    signals with agreement → boosted"; the code returns 0.95 and never reads
    ``len(similar_to)``, so a severity/report reader calibrating against the
    documented scale mis-read every normalised-clone verdict."""

    def test_normalised_clone_is_pinned_at_the_documented_value(self):
        # The existing test only asserted >= 0.9, leaving the discrepancy
        # unpinned; the real scale point is 0.95. (#3248)
        matches = [SimilarityMatch(
            name="Token", matchType="normalised-bytecode", similarity=0.95,
        )]
        assert score_confidence("Token", matches) == 0.95
        # The scale is documented where it is claimed — the bullet list.
        doc = score_confidence.__doc__ or ""
        assert "- Normalised clone" in doc and "→ 0.95" in doc
        assert "- Normalised clone → 0.9\n" not in doc

    def test_agreement_does_not_boost_and_is_not_claimed_to(self):
        # Three independent 0.6 selector-overlap hits score exactly the same
        # 0.48 as one; the docstring must not promise a boost it never
        # implemented. (#3248)
        weak = [
            SimilarityMatch(name=str(i), matchType="selector-overlap",
                            similarity=0.6)
            for i in range(3)
        ]
        assert score_confidence("", weak) == score_confidence("", weak[:1])
        assert "- Multiple weak signals" not in (score_confidence.__doc__ or "")


# ── #3249 regression tests ────────────────────────────────────────────────


class TestSlitherSimilReachesTheArtifact:
    """#3249: ``_run_slither_simil``'s parsed results were passed only to
    ``_log()`` — no SimilarityMatch was built from them, so the module's
    advertised "function-level similarity" bucket contributed nothing to
    similarityFingerprints while every consumer saw the tool as run."""

    _HITS = [
        {"contract": "Vault.withdraw", "similarity": 0.91},
        {"contract": "Vault.deposit", "similarity": 0.72},
    ]

    def _setup(self, tmp_path: Path, monkeypatch, payload) -> list:
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { uint a; }")

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            if cmd and cmd[0] == "slither-simil":
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps(payload), "",
                )
            return subprocess.CompletedProcess(cmd, 1, "", "")

        monkeypatch.setattr(sfp, "which", lambda name: name == "slither-simil")
        monkeypatch.setattr(sfp, "run", _run)
        return run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=False,
        )

    def test_matches_are_emitted_as_fingerprint_entries(self, tmp_path, monkeypatch):
        # 40 function-level matches used to reach the log and raw/ and nothing
        # else; they must now be structured evidence an auditor can read off
        # similarityFingerprints. (#3249)
        result = self._setup(tmp_path, monkeypatch, self._HITS)
        entries = [
            r for r in result
            if any(m.matchType == "function-similarity" for m in r.similarTo)
        ]
        assert len(entries) == 1
        entry = entries[0]
        assert entry.source == "slither-simil"
        assert {m.name for m in entry.similarTo} == {
            "Vault.withdraw", "Vault.deposit",
        }
        assert entry.confidenceScore > 0
        assert "slither-simil" in entry.notes

    def test_unscorable_hits_are_counted_not_invented(self, tmp_path, monkeypatch):
        # A hit with no readable name/score is not evidence at a made-up
        # strength — it is counted in the notes instead. (#3249)
        result = self._setup(
            tmp_path, monkeypatch,
            [{"contract": "Vault.withdraw", "similarity": 0.91},
             {"noise": True}, "junk", {"contract": "X", "similarity": 42}],
        )
        entry = next(r for r in result if r.source == "slither-simil")
        assert len(entry.similarTo) == 1
        assert "3 carried no readable name/score" in entry.notes

    def test_missing_binary_is_recorded_not_silent(self, tmp_path, monkeypatch):
        # "empty ≠ clean": a bucket that could not run must not be
        # indistinguishable from one that ran and found nothing. (#3249)
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { uint a; }")
        monkeypatch.setattr(sfp, "which", lambda name: False)
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=False,
        )
        assert [
            r for r in result
            if r.source == "slither-simil" and "not installed" in r.notes
        ]

    def test_skip_tools_emits_nothing(self, tmp_path):
        # Over-suppression guard: an explicit --skip-tools run is a caller
        # decision, not a degraded one, and must stay silent. (#3249)
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { uint a; }")
        result = run_similarity_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result == []

    def test_diffyscan_run_is_recorded_on_the_address_entry(self, tmp_path, monkeypatch):
        # ``_run_diffyscan``'s return value was discarded the same way, so a run
        # that produced a verdict left no trace outside raw/. (#3249)
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { uint a; }")

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            if list(cmd[:2]) == ["cast", "code"]:
                return subprocess.CompletedProcess(cmd, 0, "0x608060405200\n", "")
            if cmd and cmd[0] == "diffyscan":
                return subprocess.CompletedProcess(cmd, 0, "bytecode differs", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        monkeypatch.setattr(
            sfp, "which", lambda name: name in ("cast", "diffyscan"),
        )
        monkeypatch.setattr(sfp, "run", _run)
        scope = {"chains": [{
            "chainId": 1,
            "rpcUrl": "https://eth.example",
            "addresses": {"vault": "0xAAA"},
        }]}
        result = run_similarity_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=False,
        )
        entry = next(r for r in result if r.address == "0xAAA")
        assert "diffyscan compared Vault.sol" in entry.notes


# ── #3697 regression tests ────────────────────────────────────────────────


_DIFFYSCAN_USAGE_ERROR = (
    "usage: diffyscan [-h] [--version] [--yes]\n"
    "                 [--skip-binary-comparison] [--cache-explorer]\n"
    "                 [path]\n"
    "diffyscan: error: unrecognized arguments: --config\n"
)


class TestDiffyscanInvocationAndFailureReporting:
    """#3697: the wrapper passed the config as ``--config <path>``, an option no
    released diffyscan has — the binary takes a POSITIONAL config path. Every
    run therefore exited on ``unrecognized arguments: --config``, and because
    the caller only tested the returned text for truthiness, that usage error
    was written into fingerprint.json as ``diffyscan compared <file>`` beside
    ``similarTo: []`` and ``confidenceScore: 0.0``. One live run emitted four
    such entries, each claiming a comparison that never ran."""

    @staticmethod
    def _scope():
        return {"chains": [{
            "chainId": 42161,
            "rpcUrl": "https://arb1.example",
            "addresses": {"vault": "0xAAA"},
        }]}

    @staticmethod
    def _repo(tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { uint a; }")
        return tmp_path

    def test_config_path_is_positional_not_a_config_flag(self, tmp_path, monkeypatch):
        seen: list[list[str]] = []

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            seen.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "fully matched", "")

        monkeypatch.setattr(sfp, "which", lambda name: True)
        monkeypatch.setattr(sfp, "run", _run)
        sfp._run_diffyscan(tmp_path, "0xAAA", "src/V.sol", "https://x", None)

        assert len(seen) == 1
        cmd = seen[0]
        assert "--config" not in cmd
        # The config is the trailing positional argument.
        assert cmd[0] == "diffyscan"
        assert cmd[-1].endswith(".json")
        # Non-interactive: diffyscan prompts "Press Enter to proceed" when stdin
        # is a terminal, which would stall the phase once per address.
        assert "--yes" in cmd

    def test_usage_error_is_not_reported_as_a_comparison(self, tmp_path):
        assert sfp.diffyscan_compared(_DIFFYSCAN_USAGE_ERROR, 2) is False

    def test_nonzero_exit_with_a_verdict_still_counts_as_compared(self):
        # diffyscan exits non-zero on a real mismatch
        # (``fail_on_bytecode_comparison_error``); treating every non-zero exit
        # as "did not run" would delete the loudest verdict it produces.
        assert sfp.diffyscan_compared("bytecode differs", 1) is True

    def test_clean_exit_with_output_counts_as_compared(self):
        assert sfp.diffyscan_compared("checked 3 contracts", 0) is True

    def test_silent_clean_exit_is_not_a_comparison(self):
        assert sfp.diffyscan_compared("", 0) is False

    def test_failed_run_says_so_on_the_address_entry(self, tmp_path, monkeypatch):
        repo = self._repo(tmp_path)

        def _run(cmd, cwd=None, timeout=None, **kwargs):
            if list(cmd[:2]) == ["cast", "code"]:
                return subprocess.CompletedProcess(cmd, 0, "0x608060405200\n", "")
            if cmd and cmd[0] == "diffyscan":
                return subprocess.CompletedProcess(
                    cmd, 2, "", _DIFFYSCAN_USAGE_ERROR,
                )
            return subprocess.CompletedProcess(cmd, 1, "", "")

        monkeypatch.setattr(
            sfp, "which", lambda name: name in ("cast", "diffyscan"),
        )
        monkeypatch.setattr(sfp, "run", _run)
        result = run_similarity_fingerprint(
            repo, scope=self._scope(), fingerprint={}, environment={},
            skip_tools=False,
        )
        entry = next(r for r in result if r.address == "0xAAA")
        assert "diffyscan compared Vault.sol" not in entry.notes
        assert "did NOT compare" in entry.notes
        assert "UNVERIFIED" in entry.notes
        # The reason names what actually happened, not just that it failed.
        assert "unrecognized arguments" in entry.notes

    def test_failure_reason_is_one_readable_line(self):
        from audit_core.phases.p0_scoping.provenance_check import (
            diffyscan_failure_reason,
        )
        reason = diffyscan_failure_reason(_DIFFYSCAN_USAGE_ERROR, 2)
        assert "\n" not in reason
        assert "exited 2" in reason
        assert "unrecognized arguments: --config" in reason

    def test_failure_reason_strips_ansi_colour(self):
        from audit_core.phases.p0_scoping.provenance_check import (
            diffyscan_failure_reason,
        )
        raw = "\x1b[91m [ERROR] \x1b[0mExplorer token not found.\n"
        reason = diffyscan_failure_reason(raw, 1)
        assert "\x1b[" not in reason
        assert "Explorer token not found." in reason

    def test_failure_reason_prefers_the_error_line_over_the_last_line(self):
        # The last line of a diffyscan failure is not always the explanation;
        # a bare traceback frame or a trailing banner says nothing an auditor
        # can act on.
        from audit_core.phases.p0_scoping.provenance_check import (
            diffyscan_failure_reason,
        )
        raw = (
            "Loading config...\n"
            "ValueError: Explorer token not found. Add explorer_token_env_var\n"
            "  File \"/x/diffyscan.py\", line 877, in main\n"
        )
        reason = diffyscan_failure_reason(raw, 1)
        assert "Explorer token not found" in reason


# ── #3834 — an on-chain row must say when nothing was compared ────────────


class TestMissingComparisonSubstrate:
    """A row with `similarTo: []` and `confidenceScore: 0.0` reads as
    "compared, nothing similar". On a BOB target all 14 on-chain rows looked
    like that while both inputs were absent: the local registry was empty (the
    target had no build output the tool could find) and
    `fingerprint.selectorFingerprints` was empty, so `targetSelectors` was 0
    everywhere. Nothing had been compared. This is the same shape #3697 fixed
    one branch below, for diffyscan."""

    _SCOPE = {"chains": [{
        "chainId": 60808,
        "rpcUrl": "https://rpc.example.invalid",
        "addresses": {"lightRelay": "0x9fe7ef727da3d79e0308ff43f31ea1d077ee9f41"},
    }]}

    def _run(self, tmp_path, monkeypatch, fingerprint, *, bytecode=True):
        monkeypatch.setattr(
            sfp, "which", lambda n: "/usr/bin/cast" if n == "cast" else None)
        monkeypatch.setattr(
            sfp, "_fetch_bytecode_cast",
            lambda a, r, p: ("0x" + "60806040" * 800) if bytecode else "")
        monkeypatch.setattr(sfp, "_run_sourcify_lookup", lambda *a, **k: {})
        monkeypatch.setattr(sfp, "_run_etherscan_lookup", lambda *a, **k: {})
        return run_similarity_fingerprint(
            tmp_path, scope=self._SCOPE, fingerprint=fingerprint,
            environment={}, skip_tools=False,
        )

    def test_no_registry_and_no_selectors_says_undecided(self, tmp_path, monkeypatch):
        result = self._run(tmp_path, monkeypatch, {})
        assert len(result) == 1
        row = result[0]
        # It really did have the bytecode — that is what made the empty row
        # look like a result.
        assert row.bytecodeHash and row.codeSize
        assert "UNDECIDED" in row.notes
        assert "selector_fingerprint" in row.notes
        assert row.selectorOverlap["selectorDataUnavailable"] is True

    def test_no_selectors_alone_names_the_half_that_ran(self, tmp_path, monkeypatch):
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        result = self._run(tmp_path, monkeypatch, {})
        row = result[0]
        assert "selector overlap was not computed" in row.notes
        assert "only the bytecode-hash comparison ran" in row.notes

    def test_a_real_comparison_gets_no_note(self, tmp_path, monkeypatch):
        _make_foundry_artifact(tmp_path, "Token", "608060405200")
        fingerprint = {"selectorFingerprints": [{
            "address": "0x9fe7ef727da3d79e0308ff43f31ea1d077ee9f41",
            "detectedSelectors": [{"selector": "a9059cbb"}],
        }]}
        result = self._run(tmp_path, monkeypatch, fingerprint)
        row = result[0]
        assert "UNDECIDED" not in row.notes
        assert "selectorDataUnavailable" not in row.selectorOverlap
        assert row.selectorOverlap["targetSelectors"] == 1

    def test_the_no_bytecode_branch_is_noted_too(self, tmp_path, monkeypatch):
        # Worse than the branch above: without bytecode there is no hash
        # comparison either, so the row is entirely empty.
        result = self._run(tmp_path, monkeypatch, {}, bytecode=False)
        row = result[0]
        assert not row.bytecodeHash
        assert "UNDECIDED" in row.notes
