"""Tests for Phase 1.3.1 — Metadata & Compiler Fingerprinting."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from audit_core.phases.p1_fingerprinting import metadata_fingerprint as mfmod
from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
    _extract_addresses,
    _find_foundry_artifacts,
    _find_hardhat_build_info,
    _sourcify_match_status,
    decode_cbor_metadata,
    parse_foundry_artifact,
    parse_hardhat_build_info,
    run_metadata_fingerprint,
)

#: Canonical 0x-prefixed 20-byte addresses for the on-chain orchestration tests.
VALID_ADDRESS = "0x1234567890abcdef1234567890abcdef12345678"
OTHER_ADDRESS = "0xfedcba9876543210fedcba9876543210fedcba98"

# ── CBOR test vectors ──────────────────────────────────────────────────────
# Built with struct.pack + manual CBOR encoding matching solc output format.

# map(2): {"solc": bytes(0,8,20), "ipfs": bytes(34)}
BYTECODE_IPFS = (
    "6080604000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "000000000000a264736f6c634300081464697066735822"
    "1220abababababababababababababababababababababababababababababababab"
    "0033"
)

# map(2): {"solc": bytes(0,8,19), "bzzr1": bytes(32)}
BYTECODE_BZZR1 = (
    "60800000000000000000000000000000000000000000"
    "a264736f6c634300081365627a7a72315820"
    "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    "0032"
)

# map(3): {"solc": bytes(0,8,21), "ipfs": bytes(34), "experimental": true}
BYTECODE_EXPERIMENTAL = (
    "60800000000000000000000000000000000000000000"
    "a364736f6c634300081564697066735822"
    "1220efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
    "6c6578706572696d656e74616cf5"
    "0041"
)

# map(1): {"solc": bytes("0.8.0-ci")} — non-release (nightly) solc encodes the
# version as a UTF-8 string, not 3 bytes.  footer len = 0x000f (15 bytes).
BYTECODE_NIGHTLY = "6080" "a164736f6c6348302e382e302d6369" "000f"


# ── CBOR decoding tests ────────────────────────────────────────────────────


class TestCborDecoding:
    def test_decode_ipfs(self):
        cbor = decode_cbor_metadata(BYTECODE_IPFS)
        assert cbor.solcVersion == "0.8.20"
        assert cbor.ipfsHash != ""
        assert cbor.bzzr1Hash == ""
        assert cbor.experimental is False

    def test_decode_bzzr1(self):
        cbor = decode_cbor_metadata(BYTECODE_BZZR1)
        assert cbor.solcVersion == "0.8.19"
        assert cbor.bzzr1Hash != ""
        assert cbor.ipfsHash == ""

    def test_decode_experimental(self):
        cbor = decode_cbor_metadata(BYTECODE_EXPERIMENTAL)
        assert cbor.solcVersion == "0.8.21"
        assert cbor.ipfsHash != ""
        assert cbor.experimental is True

    def test_decode_with_0x_prefix(self):
        cbor = decode_cbor_metadata("0x" + BYTECODE_IPFS)
        assert cbor.solcVersion == "0.8.20"

    def test_decode_empty(self):
        cbor = decode_cbor_metadata("")
        assert cbor.solcVersion == ""
        assert cbor.ipfsHash == ""

    def test_decode_too_short(self):
        cbor = decode_cbor_metadata("0x60")
        assert cbor.solcVersion == ""

    def test_decode_garbage(self):
        cbor = decode_cbor_metadata("zzzz")
        assert cbor.solcVersion == ""

    def test_decode_no_footer(self):
        # Footer length says 0
        cbor = decode_cbor_metadata("6080604000000000")
        assert cbor.solcVersion == ""

    def test_decode_invalid_footer_length(self):
        # Footer length bigger than bytecode
        cbor = decode_cbor_metadata("6080ffff")
        assert cbor.solcVersion == ""

    def test_ipfs_hash_content(self):
        cbor = decode_cbor_metadata(BYTECODE_IPFS)
        assert "1220" in cbor.ipfsHash  # starts with sha256 multihash prefix
        assert "ab" in cbor.ipfsHash

    def test_bzzr1_hash_content(self):
        cbor = decode_cbor_metadata(BYTECODE_BZZR1)
        assert "cd" in cbor.bzzr1Hash

    def test_decode_nightly_version_string(self):
        # Non-3-byte solc field is a version *string*, not a hex blob.
        cbor = decode_cbor_metadata(BYTECODE_NIGHTLY)
        assert cbor.solcVersion == "0.8.0-ci"


# ── Foundry artifact parsing ──────────────────────────────────────────────


def _make_foundry_artifact(tmp_path: Path, name: str, meta: dict) -> Path:
    out_dir = tmp_path / "out" / f"{name}.sol"
    out_dir.mkdir(parents=True)
    artifact = out_dir / f"{name}.json"
    data = {"rawMetadata": json.dumps(meta)}
    artifact.write_text(json.dumps(data))
    return artifact


class TestFoundryArtifact:
    def test_parse_basic(self, tmp_path):
        meta = {
            "compiler": {"version": "0.8.20+commit.a1b2c3d4"},
            "language": "Solidity",
            "settings": {
                "evmVersion": "paris",
                "optimizer": {"enabled": True, "runs": 200},
                "metadata": {"bytecodeHash": "ipfs"},
            },
        }
        art = _make_foundry_artifact(tmp_path, "Vault", meta)
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == "0.8.20+commit.a1b2c3d4"
        assert fp.evmVersion == "paris"
        assert fp.optimizer.enabled is True
        assert fp.optimizer.runs == 200
        assert fp.language == "Solidity"
        assert fp.metadataHashType == "ipfs"

    def test_parse_no_optimizer(self, tmp_path):
        meta = {
            "compiler": {"version": "0.8.19"},
            "language": "Solidity",
            "settings": {"evmVersion": "london"},
        }
        art = _make_foundry_artifact(tmp_path, "Simple", meta)
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == "0.8.19"
        assert fp.optimizer.enabled is False
        assert fp.optimizer.runs == 0

    def test_parse_metadata_as_dict(self, tmp_path):
        meta = {
            "compiler": {"version": "0.8.22"},
            "language": "Solidity",
            "settings": {"evmVersion": "shanghai"},
        }
        out_dir = tmp_path / "out" / "Dict.sol"
        out_dir.mkdir(parents=True)
        artifact = out_dir / "Dict.json"
        artifact.write_text(json.dumps({"metadata": meta}))
        fp = parse_foundry_artifact(artifact)
        assert fp.compilerVersion == "0.8.22"

    def test_parse_invalid_json(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("not json")
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == ""

    def test_parse_empty_metadata(self, tmp_path):
        art = tmp_path / "empty.json"
        art.write_text(json.dumps({"rawMetadata": "{}"}))
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == ""

    def test_parse_missing_file(self, tmp_path):
        fp = parse_foundry_artifact(tmp_path / "nonexistent.json")
        assert fp.compilerVersion == ""

    def test_parse_null_optimizer(self, tmp_path):
        # present-but-null optimizer must not AttributeError
        meta = {
            "compiler": {"version": "0.8.20"},
            "language": "Solidity",
            "settings": {"evmVersion": "paris", "optimizer": None},
        }
        art = _make_foundry_artifact(tmp_path, "NullOpt", meta)
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == "0.8.20"
        assert fp.evmVersion == "paris"
        assert fp.optimizer.enabled is False
        assert fp.optimizer.runs == 0

    def test_parse_null_settings(self, tmp_path):
        # present-but-null settings must not AttributeError
        meta = {
            "compiler": {"version": "0.8.20"},
            "language": "Solidity",
            "settings": None,
        }
        art = _make_foundry_artifact(tmp_path, "NullSettings", meta)
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == "0.8.20"
        assert fp.evmVersion == ""
        assert fp.optimizer.runs == 0

    def test_parse_null_compiler_and_metadata(self, tmp_path):
        # present-but-null compiler and settings.metadata must not AttributeError
        meta = {
            "compiler": None,
            "language": "Solidity",
            "settings": {"metadata": None},
        }
        art = _make_foundry_artifact(tmp_path, "NullCompiler", meta)
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == ""
        assert fp.metadataHashType == ""

    def test_parse_non_utf8_bytes(self, tmp_path):
        # a non-UTF-8 byte must degrade to empty, not raise UnicodeDecodeError
        art = tmp_path / "binary.json"
        art.write_bytes(b"\xff\xfe\x00 not valid utf-8")
        fp = parse_foundry_artifact(art)
        assert fp.compilerVersion == ""


# ── Hardhat build-info parsing ────────────────────────────────────────────


def _make_hardhat_build_info(tmp_path: Path, name: str, data: dict) -> Path:
    bi_dir = tmp_path / "artifacts" / "build-info"
    bi_dir.mkdir(parents=True, exist_ok=True)
    path = bi_dir / f"{name}.json"
    path.write_text(json.dumps(data))
    return path


class TestHardhatBuildInfo:
    def test_parse_basic(self, tmp_path):
        data = {
            "solcVersion": "0.8.20",
            "input": {
                "settings": {
                    "evmVersion": "paris",
                    "optimizer": {"enabled": True, "runs": 200},
                }
            },
            "output": {
                "contracts": {
                    "contracts/Vault.sol": {
                        "Vault": {"abi": [], "evm": {}}
                    }
                }
            },
        }
        path = _make_hardhat_build_info(tmp_path, "abc123", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        fp = fps[0]
        assert fp.compilerVersion == "0.8.20"
        assert fp.evmVersion == "paris"
        assert fp.optimizer.enabled is True
        assert fp.optimizer.runs == 200
        assert "Vault" in fp.notes

    def test_parse_multiple_contracts(self, tmp_path):
        data = {
            "solcVersion": "0.8.19",
            "input": {"settings": {"evmVersion": "london"}},
            "output": {
                "contracts": {
                    "contracts/A.sol": {"A": {}},
                    "contracts/B.sol": {"B": {}},
                }
            },
        }
        path = _make_hardhat_build_info(tmp_path, "def456", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 2
        notes = [fp.notes for fp in fps]
        assert any("A" in n for n in notes)
        assert any("B" in n for n in notes)

    def test_parse_no_output(self, tmp_path):
        data = {
            "solcVersion": "0.8.18",
            "input": {"settings": {"evmVersion": "london"}},
        }
        path = _make_hardhat_build_info(tmp_path, "ghi789", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.18"

    def test_parse_invalid_json(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("nope")
        fps = parse_hardhat_build_info(path)
        assert fps == []

    def test_parse_null_input(self, tmp_path):
        # present-but-null input must not AttributeError
        data = {"solcVersion": "0.8.20", "input": None}
        path = _make_hardhat_build_info(tmp_path, "nullinput", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.20"
        assert fps[0].evmVersion == ""

    def test_parse_null_optimizer(self, tmp_path):
        # present-but-null optimizer must not AttributeError
        data = {
            "solcVersion": "0.8.20",
            "input": {"settings": {"evmVersion": "paris", "optimizer": None}},
            "output": {"contracts": {"contracts/A.sol": {"A": {}}}},
        }
        path = _make_hardhat_build_info(tmp_path, "nullopt", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        assert fps[0].optimizer.enabled is False
        assert fps[0].optimizer.runs == 0

    def test_parse_null_output(self, tmp_path):
        # present-but-null output must not AttributeError
        data = {
            "solcVersion": "0.8.20",
            "input": {"settings": {"evmVersion": "paris"}},
            "output": None,
        }
        path = _make_hardhat_build_info(tmp_path, "nulloutput", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.20"

    def test_parse_null_contracts_map(self, tmp_path):
        # present-but-null output.contracts must not AttributeError
        data = {
            "solcVersion": "0.8.20",
            "input": {"settings": {"evmVersion": "paris"}},
            "output": {"contracts": None},
        }
        path = _make_hardhat_build_info(tmp_path, "nullcmap", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.20"

    def test_parse_null_file_contract_entry(self, tmp_path):
        # a per-file contract map that is null must be skipped, not TypeError
        data = {
            "solcVersion": "0.8.20",
            "input": {"settings": {"evmVersion": "paris"}},
            "output": {"contracts": {"contracts/A.sol": None}},
        }
        path = _make_hardhat_build_info(tmp_path, "nullfilemap", data)
        fps = parse_hardhat_build_info(path)
        # null file map yields no per-contract entry → single input-settings entry
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.20"

    def test_parse_non_utf8_bytes(self, tmp_path):
        # a non-UTF-8 byte must degrade to empty, not raise UnicodeDecodeError
        path = tmp_path / "binary.json"
        path.write_bytes(b"\xff\xfe\x00 not valid utf-8")
        fps = parse_hardhat_build_info(path)
        assert fps == []


# ── artifact discovery ────────────────────────────────────────────────────


class TestArtifactDiscovery:
    def test_find_foundry_artifacts(self, tmp_path):
        (tmp_path / "out" / "Vault.sol").mkdir(parents=True)
        (tmp_path / "out" / "Vault.sol" / "Vault.json").touch()
        (tmp_path / "out" / "Vault.sol" / "Vault.dbg.json").touch()
        arts = _find_foundry_artifacts(tmp_path)
        names = [a.name for a in arts]
        assert "Vault.json" in names
        # debug file should be skipped
        assert "Vault.dbg.json" not in names

    def test_find_foundry_no_out(self, tmp_path):
        arts = _find_foundry_artifacts(tmp_path)
        assert arts == []

    def test_find_hardhat_build_info(self, tmp_path):
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        (bi / "abc.json").touch()
        (bi / "def.json").touch()
        infos = _find_hardhat_build_info(tmp_path)
        assert len(infos) == 2

    def test_find_hardhat_no_dir(self, tmp_path):
        infos = _find_hardhat_build_info(tmp_path)
        assert infos == []


# ── address extraction ────────────────────────────────────────────────────


class TestAddressExtraction:
    def test_dict_addresses(self):
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "addresses": {
                        "vault": "0xABC",
                        "strategy": "0xDEF",
                    },
                }
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 2
        assert entries[0]["address"] == "0xABC"
        assert entries[0]["chainId"] == 1
        assert entries[0]["name"] == "vault"

    def test_list_addresses(self):
        scope = {
            "chains": [
                {"chainId": 42161, "addresses": ["0x111", "0x222"]}
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 2
        assert entries[0]["address"] == "0x111"

    def test_multi_chain(self):
        scope = {
            "chains": [
                {"chainId": 1, "addresses": {"vault": "0xABC"}},
                {"chainId": 10, "addresses": {"vault": "0xDEF"}},
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 2
        chains = [e["chainId"] for e in entries]
        assert 1 in chains
        assert 10 in chains

    def test_empty_scope(self):
        assert _extract_addresses({}) == []
        assert _extract_addresses({"chains": []}) == []

    def test_empty_addresses(self):
        scope = {"chains": [{"chainId": 1, "addresses": {}}]}
        assert _extract_addresses(scope) == []


# ── Sourcify match status ────────────────────────────────────────────────


class TestSourcifyMatch:
    def test_chain_ids_format(self):
        data = {"chainIds": [{"chainId": 1, "status": "perfect"}]}
        assert _sourcify_match_status(data) == "perfect"

    def test_flat_status(self):
        data = {"status": "partial"}
        assert _sourcify_match_status(data) == "partial"

    def test_empty(self):
        assert _sourcify_match_status({}) == ""

    def test_no_chain_ids(self):
        data = {"chainIds": []}
        assert _sourcify_match_status(data) == ""

    def test_chain_ids_string_list(self):
        # Current Sourcify shape: chainIds is a list of chain-id strings and the
        # match status lives at the top level. Must not AttributeError.
        data = {"status": "perfect", "chainIds": ["1", "5"]}
        assert _sourcify_match_status(data) == "perfect"

    def test_chain_ids_string_list_no_top_status(self):
        data = {"chainIds": ["1"]}
        assert _sourcify_match_status(data) == ""


# ── full orchestration ──────────────────────────────────────────────────────


def test_run_foundry_artifacts(tmp_path):
    """Foundry artifacts get parsed when present."""
    meta = {
        "compiler": {"version": "0.8.20+commit.a1b2c3d4"},
        "language": "Solidity",
        "settings": {
            "evmVersion": "paris",
            "optimizer": {"enabled": True, "runs": 200},
        },
    }
    _make_foundry_artifact(tmp_path, "Vault", meta)

    fps = run_metadata_fingerprint(
        tmp_path, scope={}, environment={}, skip_tools=True
    )
    assert len(fps) >= 1
    vault_fp = next(
        (f for f in fps if f.compilerVersion == "0.8.20+commit.a1b2c3d4"), None
    )
    assert vault_fp is not None
    assert vault_fp.buildArtifactMatch is True
    assert vault_fp.evmVersion == "paris"


def test_run_hardhat_build_info(tmp_path):
    """Hardhat build-info files get parsed when present."""
    data = {
        "solcVersion": "0.8.19",
        "input": {
            "settings": {
                "evmVersion": "london",
                "optimizer": {"enabled": False},
            }
        },
        "output": {
            "contracts": {
                "contracts/Token.sol": {"Token": {}}
            }
        },
    }
    _make_hardhat_build_info(tmp_path, "build1", data)

    fps = run_metadata_fingerprint(
        tmp_path, scope={}, environment={}, skip_tools=True
    )
    assert len(fps) >= 1
    token_fp = next(
        (f for f in fps if f.compilerVersion == "0.8.19"), None
    )
    assert token_fp is not None
    assert token_fp.buildArtifactMatch is True


def test_run_empty_repo(tmp_path):
    """Empty repo with no addresses or artifacts → empty list."""
    fps = run_metadata_fingerprint(
        tmp_path, scope={}, environment={}, skip_tools=True
    )
    assert fps == []


def test_run_with_addresses_skip_tools(tmp_path):
    """Addresses in scope but skip_tools=True → entries with no bytecode data."""
    scope = {
        "chains": [
            {"chainId": 1, "addresses": {"vault": "0xABCDEF1234567890"}}
        ]
    }
    fps = run_metadata_fingerprint(
        tmp_path, scope=scope, environment={}, skip_tools=True
    )
    assert len(fps) == 1
    assert fps[0].address == "0xABCDEF1234567890"
    assert fps[0].chainId == 1
    assert fps[0].compilerVersion == ""  # no bytecode fetched


def test_run_raw_output(tmp_path):
    """Raw output is saved when output_dir is provided."""
    meta = {
        "compiler": {"version": "0.8.20"},
        "language": "Solidity",
        "settings": {"evmVersion": "paris"},
    }
    _make_foundry_artifact(tmp_path, "Vault", meta)

    out = tmp_path / "output"
    run_metadata_fingerprint(
        tmp_path, scope={}, environment={}, output_dir=out, skip_tools=True
    )
    raw_dir = out / "raw"
    assert (raw_dir / "foundry-artifacts.txt").exists()
    content = (raw_dir / "foundry-artifacts.txt").read_text()
    assert "0.8.20" in content


def test_run_both_artifacts(tmp_path):
    """Both Foundry and Hardhat artifacts in same repo."""
    foundry_meta = {
        "compiler": {"version": "0.8.20"},
        "language": "Solidity",
        "settings": {"evmVersion": "paris"},
    }
    _make_foundry_artifact(tmp_path, "Vault", foundry_meta)

    hardhat_data = {
        "solcVersion": "0.8.19",
        "input": {"settings": {"evmVersion": "london"}},
        "output": {"contracts": {"contracts/Token.sol": {"Token": {}}}},
    }
    _make_hardhat_build_info(tmp_path, "build1", hardhat_data)

    fps = run_metadata_fingerprint(
        tmp_path, scope={}, environment={}, skip_tools=True
    )
    versions = [f.compilerVersion for f in fps]
    assert "0.8.20" in versions
    assert "0.8.19" in versions


def test_parse_foundry_artifact_non_dict_toplevel_no_crash(tmp_path):
    """Regression (#1820 re-review): a non-dict top-level artifact JSON (or a
    scalar rawMetadata) must degrade, not raise."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        parse_foundry_artifact,
    )
    p = tmp_path / "Foo.json"
    p.write_text(json.dumps([1, 2, 3]))
    parse_foundry_artifact(p)  # must not raise
    p.write_text(json.dumps({"rawMetadata": "123"}))
    parse_foundry_artifact(p)  # scalar rawMetadata must not raise


# ── #2732: the on-chain bytecode path must actually run ────────────────────


class TestScopeRpcUrl:
    def test_extract_addresses_carries_rpc_url(self):
        # The RPC endpoint lives on scope.chains[].rpcUrl; _extract_addresses
        # dropped it, so the caller had nothing to fetch bytecode with. (#2732)
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"vault": "0xAbc"},
                },
                {
                    "chainId": 10,
                    "rpcUrl": "https://op.example",
                    "addresses": ["0xDef"],
                },
            ]
        }
        entries = _extract_addresses(scope)
        assert entries[0]["rpcUrl"] == "https://eth.example"
        assert entries[1]["rpcUrl"] == "https://op.example"

    def test_extract_addresses_null_rpc_url_degrades(self):
        # An explicit null rpcUrl is not covered by get()'s default. (#2732)
        scope = {
            "chains": [
                {"chainId": 1, "rpcUrl": None, "addresses": {"vault": "0xAbc"}}
            ]
        }
        assert _extract_addresses(scope)[0]["rpcUrl"] == ""

    def test_onchain_cbor_footer_is_actually_decoded(self, tmp_path, monkeypatch):
        # Before: default_rpc came from environment["rpcEndpoints"], a key the
        # Environment model and environment.json never carry, so `if has_cast
        # and default_rpc` was unreachable — `cast code` never ran and every
        # on-chain target was emitted with an empty CborMetadata, i.e. a
        # contract with an intact metadata footer read exactly like one whose
        # metadata was stripped (bytecodeHash: none), a real signal. (#2732)
        calls: list[tuple[str, str]] = []

        def _fake_fetch(address, rpc_url, repo):
            calls.append((address, rpc_url))
            return BYTECODE_IPFS

        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "cast")
        monkeypatch.setattr(mfmod, "_fetch_bytecode_cast", _fake_fetch)

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"vault": VALID_ADDRESS},
                }
            ]
        }
        fps = run_metadata_fingerprint(tmp_path, scope=scope, environment={})
        assert calls == [(VALID_ADDRESS, "https://eth.example")]
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.20"
        assert fps[0].metadataHashType == "ipfs"
        assert fps[0].cbor.ipfsHash.startswith("1220")

    def test_each_chain_uses_its_own_rpc(self, tmp_path, monkeypatch):
        # A single default endpoint queried every chain's addresses, so in a
        # multi-chain scope the L2 address was looked up on the L1 RPC. (#2732)
        calls: list[tuple[str, str]] = []

        def _fake_fetch(address, rpc_url, repo):
            calls.append((address, rpc_url))
            return BYTECODE_IPFS

        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "cast")
        monkeypatch.setattr(mfmod, "_fetch_bytecode_cast", _fake_fetch)

        scope = {
            "chains": [
                {"chainId": 1, "rpcUrl": "https://eth.example",
                 "addresses": {"vault": VALID_ADDRESS}},
                {"chainId": 10, "rpcUrl": "https://op.example",
                 "addresses": {"vault": OTHER_ADDRESS}},
            ]
        }
        run_metadata_fingerprint(tmp_path, scope=scope, environment={})
        assert calls == [
            (VALID_ADDRESS, "https://eth.example"),
            (OTHER_ADDRESS, "https://op.example"),
        ]

    def test_legacy_environment_endpoint_still_honoured(
        self, tmp_path, monkeypatch
    ):
        # The legacy environment["rpcEndpoints"] key stays a fallback for a
        # chain entry that carries no rpcUrl of its own. (#2732)
        calls: list[tuple[str, str]] = []

        def _fake_fetch(address, rpc_url, repo):
            calls.append((address, rpc_url))
            return BYTECODE_IPFS

        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "cast")
        monkeypatch.setattr(mfmod, "_fetch_bytecode_cast", _fake_fetch)

        scope = {"chains": [{"chainId": 1, "addresses": {"vault": VALID_ADDRESS}}]}
        run_metadata_fingerprint(
            tmp_path,
            scope=scope,
            environment={"rpcEndpoints": ["https://legacy.example"]},
        )
        assert calls == [(VALID_ADDRESS, "https://legacy.example")]


# ── #2855: scope-supplied labels must not escape into the filesystem ───────


class TestRawFilenameSanitisation:
    def _patched(self, monkeypatch):
        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "cast")
        monkeypatch.setattr(
            mfmod, "_fetch_bytecode_cast", lambda a, r, p: BYTECODE_IPFS
        )

    def test_label_with_slash_does_not_crash_the_phase(
        self, tmp_path, monkeypatch
    ):
        # A hierarchical scope label ("periphery/Router") was interpolated raw
        # into the save_raw filename, so the write targeted the non-existent
        # directory raw/bytecode-periphery/ and the FileNotFoundError propagated
        # out of run_metadata_fingerprint, killing Phase 1.3.1. (#2855)
        self._patched(monkeypatch)
        out = tmp_path / "output"
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"periphery/Router": VALID_ADDRESS},
                }
            ]
        }
        fps = run_metadata_fingerprint(
            tmp_path, scope=scope, environment={}, output_dir=out
        )
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.8.20"
        written = {p.name for p in (out / "raw").glob("*.txt")}
        assert written == {"bytecode-periphery-router.txt", "cbor-periphery-router.txt"}

    def test_traversing_label_stays_inside_output_dir(self, tmp_path, monkeypatch):
        # A label like "../../pwned" resolves lexically, so the raw artifact was
        # written outside output_dir entirely — the path-traversal class
        # _valid_address was added to bytecode_arch_viz to prevent. (#2855)
        self._patched(monkeypatch)
        out = tmp_path / "output"
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"../../pwned": VALID_ADDRESS},
                }
            ]
        }
        run_metadata_fingerprint(
            tmp_path, scope=scope, environment={}, output_dir=out
        )
        written = sorted((out / "raw").glob("*.txt"))
        assert [p.name for p in written] == [
            "bytecode-pwned.txt",
            "cbor-pwned.txt",
        ]
        for p in written:
            assert out in p.resolve().parents

    def test_unnamed_list_address_label_falls_back(self, tmp_path, monkeypatch):
        # A list-form addresses[] entry has no label; the address itself is
        # slugged so the filename is still well-formed. (#2855)
        self._patched(monkeypatch)
        out = tmp_path / "output"
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": [VALID_ADDRESS],
                }
            ]
        }
        run_metadata_fingerprint(
            tmp_path, scope=scope, environment={}, output_dir=out
        )
        assert (out / "raw" / f"bytecode-{VALID_ADDRESS.lower()}.txt").exists()

    def test_sourcify_not_queried_for_non_canonical_address(
        self, tmp_path, monkeypatch
    ):
        # The address is interpolated into the Sourcify query string, so a
        # crafted scope value ("0x..&chainIds=137") could rewrite the chain the
        # lookup asks about. It is now withheld — and said so in notes, since an
        # empty sourcifyMatch otherwise reads as "not verified". (#2855)
        queried: list[str] = []

        def _fake_query(address, chain_id, repo):
            queried.append(address)
            return {"status": "perfect"}

        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "curl")
        monkeypatch.setattr(mfmod, "_query_sourcify", _fake_query)

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "addresses": {
                        "evil": f"{VALID_ADDRESS}&chainIds=137",
                        "vault": VALID_ADDRESS,
                    },
                }
            ]
        }
        fps = run_metadata_fingerprint(tmp_path, scope=scope, environment={})
        assert queried == [VALID_ADDRESS]
        assert fps[0].sourcifyMatch == ""
        assert "not queried" in fps[0].notes
        assert fps[1].sourcifyMatch == "perfect"


# ── #3069: the solc-0.4.x bzzr0 Swarm footer must decode ──────────────────

# map(2): {"solc": bytes(0,4,24), "bzzr0": bytes(32)} — the canonical footer of
# a contract compiled with solc 0.4.24.  footer len = 0x0032 (50 bytes).
BYTECODE_BZZR0 = (
    "60800000000000000000000000000000000000000000"
    "a264736f6c634300041865627a7a72305820"
    "abababababababababababababababababababababababababababababababab"
    "0032"
)


class TestBzzr0Footer:
    def test_decode_bzzr0(self):
        # bzzr0 was not in the recognised key set, so it fell into the generic
        # skip branch: a legacy 0.4.x contract — whose Swarm hash is the only
        # metadata it carries — decoded to an entirely empty CborMetadata, i.e.
        # no compiler *and* no metadata hash, which reads downstream as
        # "metadata stripped / unverifiable deployment". (#3069)
        cbor = decode_cbor_metadata(BYTECODE_BZZR0)
        assert cbor.solcVersion == "0.4.24"
        assert cbor.bzzr1Hash == "ab" * 32
        assert cbor.ipfsHash == ""

    def test_decode_bzzr0_only_footer(self):
        # The 0.4.x footer where the Swarm hash is the *whole* map: before the
        # fix this decoded to CborMetadata(), i.e. no compiler and no metadata
        # hash for a contract whose metadata is present and parseable. (#3069)
        body = "60806040" * 8
        footer = "a165627a7a72305820" + "ab" * 32
        cbor = decode_cbor_metadata(body + footer + "0029")
        assert cbor.bzzr1Hash == "ab" * 32

    def test_decode_bzzr0_with_0x_prefix(self):
        # Same framing path as the other footers. (#3069)
        cbor = decode_cbor_metadata("0x" + BYTECODE_BZZR0)
        assert cbor.solcVersion == "0.4.24"

    def test_bzzr1_still_reported_as_bzzr1(self):
        # Both Swarm variants share CborMetadata's one hash slot, so the key
        # they came from must be carried separately — a bzzr1 footer must not
        # start being labelled bzzr0. (#3069)
        cbor, key = mfmod._decode_cbor_metadata_typed(BYTECODE_BZZR1)
        assert key == "bzzr1"
        assert cbor.bzzr1Hash != ""

    def test_no_swarm_hash_reports_no_key(self):
        # An ipfs-only footer carries no Swarm key at all. (#3069)
        _, key = mfmod._decode_cbor_metadata_typed(BYTECODE_IPFS)
        assert key == ""

    def test_metadata_hash_type_is_bzzr0_not_bzzr1(self, tmp_path, monkeypatch):
        # The recovered hash must be labelled with the key that produced it: a
        # 0.4.x deployment reported as "bzzr1" would send an auditor comparing
        # it against the wrong published-metadata scheme. (#3069)
        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "cast")
        monkeypatch.setattr(
            mfmod, "_fetch_bytecode_cast", lambda a, r, p: BYTECODE_BZZR0
        )
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"vault": VALID_ADDRESS},
                }
            ]
        }
        fps = run_metadata_fingerprint(tmp_path, scope=scope, environment={})
        assert len(fps) == 1
        assert fps[0].compilerVersion == "0.4.24"
        assert fps[0].metadataHash == "ab" * 32
        assert fps[0].metadataHashType == "bzzr0"


# ── #3070: a contract whose name contains "debug" is still in scope ────────


class TestDebugNamedArtifacts:
    def test_contract_named_debug_is_not_dropped(self, tmp_path):
        # The discovery filter substring-tested the whole filename for "debug",
        # so a real in-scope contract (DebugToken.sol, Debuggable.sol) was
        # excluded from metadataFingerprints[] — hiding exactly the
        # compiler-version / optimizer divergence Phase 1.3.1 exists to
        # surface. Only the ".dbg." sidecar may be skipped. (#3070)
        for name in ("DebugToken", "Debuggable", "SafeDebug", "Vault"):
            d = tmp_path / "out" / f"{name}.sol"
            d.mkdir(parents=True)
            (d / f"{name}.json").touch()
        (tmp_path / "out" / "Vault.sol" / "Vault.dbg.json").touch()

        names = [a.name for a in _find_foundry_artifacts(tmp_path)]
        assert names == [
            "DebugToken.json",
            "Debuggable.json",
            "SafeDebug.json",
            "Vault.json",
        ]

    def test_debug_named_contract_reaches_the_fingerprints(self, tmp_path):
        # End-to-end: the dropped artifact never reached the inventory. (#3070)
        meta = {
            "compiler": {"version": "0.8.20"},
            "language": "Solidity",
            "settings": {"evmVersion": "paris"},
        }
        _make_foundry_artifact(tmp_path, "DebugToken", meta)
        fps = run_metadata_fingerprint(
            tmp_path, scope={}, environment={}, skip_tools=True
        )
        assert [fp.notes for fp in fps] == ["out/DebugToken.sol/DebugToken.json"]


# ── #3071: a malformed scope.json chains entry must not kill the phase ─────


class TestMalformedChainEntries:
    def test_extract_addresses_skips_non_dict_chain(self):
        # scope.json is hand-editable and /scope accepts partial input, so a
        # chains entry can be a bare address string or null; `chain.get(...)`
        # raised AttributeError instead of skipping it. (#3071)
        scope = {"chains": ["0xdeadbeef", None, 42]}
        assert _extract_addresses(scope) == []

    def test_extract_addresses_keeps_the_well_formed_chains(self):
        # A single malformed sibling must not cost the valid entries. (#3071)
        scope = {
            "chains": [
                "0xdeadbeef",
                {"chainId": 1, "rpcUrl": "https://eth.example",
                 "addresses": {"vault": VALID_ADDRESS}},
            ]
        }
        entries = _extract_addresses(scope)
        assert [e["address"] for e in entries] == [VALID_ADDRESS]

    def test_null_chains_degrades(self):
        # An explicit null chains is not covered by get()'s default. (#3071)
        assert _extract_addresses({"chains": None}) == []

    def test_phase_still_parses_local_artifacts(self, tmp_path):
        # The AttributeError propagated out of run_metadata_fingerprint, so a
        # single bad scope entry aborted Phase 1.3.1 before the local
        # build-artifact parsing — which does not depend on scope at all —
        # could run. (#3071)
        meta = {
            "compiler": {"version": "0.8.20"},
            "language": "Solidity",
            "settings": {"evmVersion": "paris"},
        }
        _make_foundry_artifact(tmp_path, "Vault", meta)
        fps = run_metadata_fingerprint(
            tmp_path,
            scope={"chains": ["0xdeadbeef"]},
            environment={},
            skip_tools=True,
        )
        assert [fp.compilerVersion for fp in fps] == ["0.8.20"]


# ── #3246: each fingerprint owns its Optimizer ────────────────────────────


class TestOptimizerNotShared:
    def test_optimizer_is_per_fingerprint(self, tmp_path):
        # One Optimizer instance was built per build-info file and handed to
        # every fingerprint from it, so all contracts of a compilation unit
        # aliased one mutable value object: a later per-contract normalisation
        # (fp.optimizer.runs = 0) silently rewrote the optimizer settings
        # reported for contracts it never touched. (#3246)
        data = {
            "solcVersion": "0.8.20",
            "input": {
                "settings": {
                    "evmVersion": "paris",
                    "optimizer": {"enabled": True, "runs": 200},
                }
            },
            "output": {
                "contracts": {"a.sol": {"A": {}}, "b.sol": {"B": {}}},
            },
        }
        path = _make_hardhat_build_info(tmp_path, "shared", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 2
        assert fps[0].optimizer is not fps[1].optimizer
        fps[0].optimizer.runs = 1
        assert fps[1].optimizer.runs == 200

    def test_fallback_entry_owns_its_optimizer(self, tmp_path):
        # The no-output-contracts fallback shared the same instance. (#3246)
        data = {
            "solcVersion": "0.8.20",
            "input": {"settings": {"optimizer": {"enabled": True, "runs": 999}}},
        }
        path = _make_hardhat_build_info(tmp_path, "nooutput", data)
        fps = parse_hardhat_build_info(path)
        assert len(fps) == 1
        assert fps[0].optimizer.runs == 999
        fps[0].optimizer.runs = 0
        assert parse_hardhat_build_info(path)[0].optimizer.runs == 999

    def test_hardhat3_output_sidecar_is_not_a_build_info(self, tmp_path):
        # Hardhat 3 splits one compilation job into `<id>.json` (input +
        # solcVersion) and `<id>.output.json` (output only). The raw `*.json`
        # glob matched both, and the sidecar parsed into one fingerprint per
        # contract claiming compiler "", evmVersion "" and the optimizer off —
        # stamped buildArtifactMatch=True, so it read as a confirmed build.
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        (bi / "solc-0_8_27-abc.json").write_text(json.dumps({
            "solcVersion": "0.8.27",
            "input": {"settings": {
                "evmVersion": "cancun",
                "optimizer": {"enabled": True, "runs": 200},
            }},
        }))
        (bi / "solc-0_8_27-abc.output.json").write_text(json.dumps({
            "output": {"contracts": {"contracts/A.sol": {"A": {}}}},
        }))

        found = _find_hardhat_build_info(tmp_path)
        assert [p.name for p in found] == ["solc-0_8_27-abc.json"]

        # The per-contract detail is not lost with the sidecar: the input file
        # follows it, so each contract keeps its real compiler + settings.
        fps = [fp for p in found for fp in parse_hardhat_build_info(p)]
        assert [fp.notes for fp in fps] == ["contracts/A.sol:A"]
        assert all(fp.compilerVersion == "0.8.27" for fp in fps)
        assert all(fp.evmVersion == "cancun" for fp in fps)
        assert all(fp.optimizer.enabled and fp.optimizer.runs == 200 for fp in fps)


class TestOptimizerIsNotMeasuredFromCbor:
    """#3698: the CBOR footer cannot answer the optimizer question."""

    def test_onchain_entry_leaves_the_optimizer_unmeasured(
        self, tmp_path, monkeypatch,
    ):
        # The footer solc appends to deployed bytecode encodes the compiler
        # version and the metadata hash, and nothing about the optimizer —
        # those settings live only in the metadata JSON behind that hash. The
        # field defaulted to `Optimizer()`, so every bytecode-only fingerprint
        # serialised `{"enabled": false, "runs": 0}` next to a correctly
        # recovered compiler version, and a reader could not tell "the
        # optimizer was off" from "the footer does not say". On a target whose
        # explorer record says optimization on / 200 runs, all 31 addresses
        # claimed it off.
        monkeypatch.setattr(mfmod, "which", lambda tool: tool == "cast")
        monkeypatch.setattr(
            mfmod, "_fetch_bytecode_cast", lambda a, r, p: BYTECODE_IPFS,
        )
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.example",
                    "addresses": {"vault": VALID_ADDRESS},
                }
            ]
        }

        fps = run_metadata_fingerprint(tmp_path, scope=scope, environment={})

        assert len(fps) == 1
        # The version IS recoverable and is still reported.
        assert fps[0].compilerVersion == "0.8.20"
        # The optimizer is not, and says so instead of reading as "off".
        assert fps[0].optimizer is None
        assert fps[0].optimizerSource == "not-encoded-in-cbor"
        assert asdict(fps[0])["optimizer"] is None

    def test_build_artifact_optimizer_is_still_a_reading(self, tmp_path):
        # The fix must not blank a value that WAS measured: a build artifact
        # carries the full metadata JSON, where the optimizer block is real.
        art = tmp_path / "Vault.json"
        art.write_text(json.dumps({
            "rawMetadata": json.dumps({
                "compiler": {"version": "0.8.15+commit.e14f2714"},
                "language": "Solidity",
                "settings": {
                    "evmVersion": "london",
                    "optimizer": {"enabled": True, "runs": 200},
                },
            }),
        }))

        fp = parse_foundry_artifact(art)

        assert fp.optimizer is not None
        assert fp.optimizer.enabled is True
        assert fp.optimizer.runs == 200
        assert fp.optimizerSource == "foundry-artifact"
