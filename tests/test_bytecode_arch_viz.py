"""Tests for Phase 1.7.3 — Bytecode-Side Architecture Visualization."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import CfgEntry, DecompilationEntry, Visualizations
from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
    _extract_addresses,
    _extract_proxy_pattern,
    _extract_recovered_selectors,
    find_bytecode_file,
    run_bytecode_arch_viz,
    run_ethersolve,
    run_ethersplay_disasm,
    run_evm_cfg_builder,
    run_ghidra_evm,
)

# ── test helpers ────────────────────────────────────────────────────────────

ADDR = "0x1234567890abcdef1234567890abcdef12345678"
ADDR2 = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"

MOD = "audit_core.phases.p1_fingerprinting.bytecode_arch_viz"


def _ok(stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=stderr)


def _empty():
    return _ok("", "")


def _make_bytecode(repo: Path, address: str) -> Path:
    d = repo / "bytecode"
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{address}.bin"
    f.write_bytes(b"\x60\x80\x60\x40\x52")
    return f


# ── _extract_addresses ─────────────────────────────────────────────────────


class TestExtractAddresses:
    def test_chains_strings(self):
        scope = {"chains": [{"chainId": 1, "addresses": [ADDR, ADDR2]}]}
        result = _extract_addresses(scope)
        assert len(result) == 2
        assert result[0] == {"address": ADDR, "chainId": 1}
        assert result[1] == {"address": ADDR2, "chainId": 1}

    def test_chains_dicts(self):
        scope = {
            "chains": [
                {"chainId": 137, "addresses": [{"address": ADDR}]}
            ]
        }
        result = _extract_addresses(scope)
        assert len(result) == 1
        assert result[0]["chainId"] == 137

    def test_chains_named_dict(self):
        # Canonical ChainEntry.addresses is a {name: address} dict; the address
        # VALUE must be extracted, not the name key (regression).
        scope = {"chains": [{"chainId": 1, "addresses": {"vault": ADDR, "pool": ADDR2}}]}
        result = _extract_addresses(scope)
        assert {r["address"] for r in result} == {ADDR, ADDR2}
        assert all(r["chainId"] == 1 for r in result)

    def test_target_addresses_fallback(self):
        scope = {"target": {"addresses": [ADDR]}}
        result = _extract_addresses(scope)
        assert len(result) == 1
        assert result[0]["address"] == ADDR
        assert result[0]["chainId"] == 0

    def test_flat_addresses_fallback(self):
        scope = {"addresses": [ADDR]}
        result = _extract_addresses(scope)
        assert len(result) == 1
        assert result[0]["address"] == ADDR

    def test_empty(self):
        assert _extract_addresses({}) == []

    def test_filters_empty(self):
        scope = {"addresses": [""]}
        assert _extract_addresses(scope) == []

    def test_multiple_chains(self):
        scope = {
            "chains": [
                {"chainId": 1, "addresses": [ADDR]},
                {"chainId": 10, "addresses": [ADDR2]},
            ]
        }
        result = _extract_addresses(scope)
        assert len(result) == 2
        assert result[0]["chainId"] == 1
        assert result[1]["chainId"] == 10

    def test_chain_id_alias(self):
        scope = {"chains": [{"id": 42, "addresses": [ADDR]}]}
        result = _extract_addresses(scope)
        assert result[0]["chainId"] == 42

    def test_target_addresses_dict(self):
        scope = {
            "target": {
                "addresses": [{"address": ADDR, "chainId": 56}]
            }
        }
        result = _extract_addresses(scope)
        assert result[0]["chainId"] == 56


# ── _extract_proxy_pattern ─────────────────────────────────────────────────


class TestExtractProxyPattern:
    def test_from_abi_fingerprints(self):
        fp = {"abiFingerprints": [{"proxyPattern": "UUPS"}]}
        assert _extract_proxy_pattern(fp) == "UUPS"

    def test_top_level(self):
        fp = {"proxyPattern": "transparent"}
        assert _extract_proxy_pattern(fp) == "transparent"

    def test_empty(self):
        assert _extract_proxy_pattern({}) == ""

    def test_abi_fingerprints_takes_priority(self):
        fp = {
            "proxyPattern": "beacon",
            "abiFingerprints": [{"proxyPattern": "UUPS"}],
        }
        assert _extract_proxy_pattern(fp) == "UUPS"


# ── _extract_recovered_selectors ──────────────────────────────────────────


class TestExtractRecoveredSelectors:
    def test_matching_address(self):
        fp = {
            "abiFingerprints": [
                {
                    "address": ADDR,
                    "recoveredABI": [
                        {"selector": "0x12345678", "name": "transfer"},
                    ],
                }
            ]
        }
        result = _extract_recovered_selectors(fp, ADDR)
        assert result == {"0x12345678": "transfer"}

    def test_case_insensitive(self):
        fp = {
            "abiFingerprints": [
                {
                    "address": ADDR.upper(),
                    "recoveredABI": [
                        {"selector": "0xaa", "name": "foo"},
                    ],
                }
            ]
        }
        assert _extract_recovered_selectors(fp, ADDR.lower()) == {"0xaa": "foo"}

    def test_empty_fingerprint(self):
        assert _extract_recovered_selectors({}, ADDR) == {}

    def test_no_matching_address(self):
        fp = {
            "abiFingerprints": [
                {
                    "address": ADDR2,
                    "recoveredABI": [
                        {"selector": "0xaa", "name": "bar"},
                    ],
                }
            ]
        }
        assert _extract_recovered_selectors(fp, ADDR) == {}

    def test_empty_address_matches_all(self):
        fp = {
            "abiFingerprints": [
                {
                    "address": "",
                    "recoveredABI": [
                        {"selector": "0xbb", "name": "baz"},
                    ],
                }
            ]
        }
        assert _extract_recovered_selectors(fp, ADDR) == {"0xbb": "baz"}


# ── find_bytecode_file ─────────────────────────────────────────────────────


class TestFindBytecodeFile:
    def test_finds_bin(self, tmp_path):
        f = _make_bytecode(tmp_path, ADDR)
        assert find_bytecode_file(tmp_path, ADDR) == f

    def test_finds_hex(self, tmp_path):
        d = tmp_path / "bytecode"
        d.mkdir()
        f = d / f"{ADDR}.hex"
        f.write_text("0x608060405234")
        assert find_bytecode_file(tmp_path, ADDR) == f

    def test_finds_root_level(self, tmp_path):
        f = tmp_path / f"{ADDR}.bin"
        f.write_bytes(b"\x60\x80")
        assert find_bytecode_file(tmp_path, ADDR) == f

    def test_returns_none(self, tmp_path):
        assert find_bytecode_file(tmp_path, ADDR) is None

    def test_rglob_fallback(self, tmp_path):
        d = tmp_path / "artifacts" / "deep"
        d.mkdir(parents=True)
        f = d / f"something_{ADDR[-8:]}.bin"
        f.write_bytes(b"\x60")
        assert find_bytecode_file(tmp_path, ADDR) == f


# ── run_evm_cfg_builder ───────────────────────────────────────────────────


class TestRunEvmCfgBuilder:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_not_installed(self, mock_w, tmp_path):
        assert run_evm_cfg_builder(tmp_path, tmp_path, ADDR) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success_file_output(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def side_effect(cmd, cwd, timeout):
            out = out_dir / f"evm-cfg-{ADDR}.dot"
            out.write_text("digraph G { A -> B; }")
            return _ok()

        mock_run.side_effect = side_effect
        entry = run_evm_cfg_builder(tmp_path, out_dir, ADDR)
        assert entry is not None
        assert entry.tool == "evm-cfg-builder"
        assert entry.address == ADDR
        assert entry.format == "dot"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success_stdout_output(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok("digraph G { A -> B; }")

        entry = run_evm_cfg_builder(tmp_path, out_dir, ADDR)
        assert entry is not None
        assert entry.format == "dot"

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_evm_cfg_builder(tmp_path, out_dir, ADDR) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_with_bytecode_path(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        bc = _make_bytecode(tmp_path, ADDR)

        def side_effect(cmd, cwd, timeout):
            assert str(bc) in cmd
            out = out_dir / f"evm-cfg-{ADDR}.dot"
            out.write_text("digraph G { }")
            return _ok()

        mock_run.side_effect = side_effect
        entry = run_evm_cfg_builder(tmp_path, out_dir, ADDR, bc)
        assert entry is not None


# ── run_ethersolve ─────────────────────────────────────────────────────────


class TestRunEthersolve:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_not_installed(self, mock_w, tmp_path):
        assert run_ethersolve(tmp_path, tmp_path, ADDR) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def side_effect(cmd, cwd, timeout):
            out = out_dir / f"ethersolve-{ADDR}.json"
            out.write_text(json.dumps({"blocks": [{"offset": 0}]}))
            return _ok()

        mock_run.side_effect = side_effect
        entry = run_ethersolve(tmp_path, out_dir, ADDR)
        assert entry is not None
        assert entry.tool == "ethersolve"
        assert entry.format == "json"

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_ethersolve(tmp_path, out_dir, ADDR) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_with_bytecode_path(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        bc = _make_bytecode(tmp_path, ADDR)

        def side_effect(cmd, cwd, timeout):
            assert str(bc) in cmd
            out = out_dir / f"ethersolve-{ADDR}.json"
            out.write_text("{}")
            return _ok()

        mock_run.side_effect = side_effect
        entry = run_ethersolve(tmp_path, out_dir, ADDR, bc)
        assert entry is not None


# ── run_ghidra_evm ─────────────────────────────────────────────────────────


class TestRunGhidraEvm:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_not_installed(self, mock_w, tmp_path):
        cfg, decomp = run_ghidra_evm(tmp_path, tmp_path, ADDR)
        assert cfg is None
        assert decomp is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_decomp_from_stdout(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok("uint256 function_0x12345678() {\n  return 42;\n}")

        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR)
        assert decomp is not None
        assert decomp.tool == "ghidra-evm"
        assert decomp.address == ADDR
        assert decomp.format == "c"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_cfg_from_file(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        cfg_file = out_dir / f"ghidra-cfg-{ADDR}.dot"
        cfg_file.write_text("digraph G { A -> B; }")
        mock_run.return_value = _ok("decompiled code")

        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR)
        assert cfg is not None
        assert cfg.tool == "ghidra-evm"
        assert cfg.format == "dot"
        assert decomp is not None

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR)
        assert cfg is None
        assert decomp is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_with_bytecode_path(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        bc = _make_bytecode(tmp_path, ADDR)

        def side_effect(cmd, cwd, timeout):
            assert str(bc) in cmd
            return _ok("decompiled")

        mock_run.side_effect = side_effect
        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR, bc)
        assert decomp is not None


# ── run_ethersplay_disasm ──────────────────────────────────────────────────


class TestRunEthersplayDisasm:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_not_installed(self, mock_w, tmp_path):
        assert run_ethersplay_disasm(tmp_path, tmp_path, ADDR) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success_file(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def side_effect(cmd, cwd, timeout):
            out = out_dir / f"ethersplay-{ADDR}.txt"
            out.write_text("PUSH1 0x80\nPUSH1 0x40\n")
            return _ok()

        mock_run.side_effect = side_effect
        entry = run_ethersplay_disasm(tmp_path, out_dir, ADDR)
        assert entry is not None
        assert entry.tool == "ethersplay"
        assert entry.format == "text"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success_stdout(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok("PUSH1 0x80\nPUSH1 0x40\n")

        entry = run_ethersplay_disasm(tmp_path, out_dir, ADDR)
        assert entry is not None
        assert entry.format == "text"

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_ethersplay_disasm(tmp_path, out_dir, ADDR) is None


# ── orchestrator ───────────────────────────────────────────────────────────


class TestRunBytecodeArchViz:
    def _scope_one(self) -> dict:
        return {"chains": [{"chainId": 1, "addresses": [ADDR]}]}

    def _scope_two(self) -> dict:
        return {"chains": [{"chainId": 1, "addresses": [ADDR, ADDR2]}]}

    def test_skip_tools(self, tmp_path):
        viz = run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(viz, Visualizations)
        assert viz.cfgs == []
        assert viz.decompilations == []

    def test_empty_scope(self, tmp_path):
        viz = run_bytecode_arch_viz(
            tmp_path, {}, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert viz.cfgs == []
        assert viz.decompilations == []

    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder")
    def test_single_cfg(self, mock_ecb, mock_es, mock_gh, mock_ep, tmp_path):
        mock_ecb.return_value = CfgEntry(
            tool="evm-cfg-builder", address=ADDR, format="dot", path="cfg.dot",
        )
        viz = run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert len(viz.cfgs) == 1
        assert viz.cfgs[0].tool == "evm-cfg-builder"

    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm")
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_ghidra_both(self, mock_ecb, mock_es, mock_gh, mock_ep, tmp_path):
        mock_gh.return_value = (
            CfgEntry(tool="ghidra-evm", address=ADDR, format="dot", path="cfg.dot"),
            DecompilationEntry(tool="ghidra-evm", address=ADDR, format="c", path="decomp.c"),
        )
        viz = run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert len(viz.cfgs) == 1
        assert len(viz.decompilations) == 1

    @patch(f"{MOD}.run_ethersplay_disasm")
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_ethersplay_decomp(self, mock_ecb, mock_es, mock_gh, mock_ep, tmp_path):
        mock_ep.return_value = DecompilationEntry(
            tool="ethersplay", address=ADDR, format="text", path="disasm.txt",
        )
        viz = run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert len(viz.decompilations) == 1
        assert viz.decompilations[0].tool == "ethersplay"

    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve")
    @patch(f"{MOD}.run_evm_cfg_builder")
    def test_multiple_addresses(self, mock_ecb, mock_es, mock_gh, mock_ep, tmp_path):
        mock_ecb.side_effect = [
            CfgEntry(tool="evm-cfg-builder", address=ADDR, format="dot", path="a.dot"),
            CfgEntry(tool="evm-cfg-builder", address=ADDR2, format="dot", path="b.dot"),
        ]
        mock_es.side_effect = [
            CfgEntry(tool="ethersolve", address=ADDR, format="json", path="a.json"),
            None,
        ]
        viz = run_bytecode_arch_viz(
            tmp_path, self._scope_two(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert len(viz.cfgs) == 3

    def test_preserves_existing_call_graphs(self, tmp_path):
        existing = {
            "callGraphs": [{"tool": "surya", "scope": "all", "format": "dot", "path": "cg.dot"}],
            "inheritanceGraphs": [],
            "sequenceDiagrams": [],
            "storageMaps": [],
            "notes": "existing note",
        }
        viz = run_bytecode_arch_viz(
            tmp_path, {}, {}, existing,
            output_dir=tmp_path, skip_tools=True,
        )
        assert len(viz.callGraphs) == 1
        assert viz.notes == "existing note"

    def test_preserves_storage_maps(self, tmp_path):
        existing = {
            "storageMaps": [
                {"tool": "sol2uml", "contract": "Vault", "format": "svg", "path": "s.svg", "upgradeBaseline": False}
            ],
        }
        viz = run_bytecode_arch_viz(
            tmp_path, {}, {}, existing,
            output_dir=tmp_path, skip_tools=True,
        )
        assert len(viz.storageMaps) == 1

    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_no_results(self, mock_ecb, mock_es, mock_gh, mock_ep, tmp_path):
        viz = run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert viz.cfgs == []
        assert viz.decompilations == []

    @patch(f"{MOD}.find_bytecode_file")
    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_bytecode_file_found(self, mock_ecb, mock_es, mock_gh, mock_ep, mock_find, tmp_path):
        bc = _make_bytecode(tmp_path, ADDR)
        mock_find.return_value = bc
        run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        # Tool runners receive bytecode_path
        assert mock_ecb.call_args[0][3] == bc


# ── model serialization ───────────────────────────────────────────────────


class TestModelSerialization:
    def test_cfg_entry_asdict(self):
        entry = CfgEntry(tool="evm-cfg-builder", address=ADDR, format="dot", path="out.dot")
        d = entry.__dict__
        assert d == {"tool": "evm-cfg-builder", "address": ADDR, "format": "dot", "path": "out.dot"}

    def test_decompilation_entry_asdict(self):
        entry = DecompilationEntry(tool="ghidra-evm", address=ADDR, format="c", path="out.c")
        d = entry.__dict__
        assert d == {"tool": "ghidra-evm", "address": ADDR, "format": "c", "path": "out.c"}

    def test_visualizations_to_dict_includes_cfgs(self):
        viz = Visualizations(
            cfgs=[CfgEntry(tool="t", address="a", format="dot", path="p")],
            decompilations=[DecompilationEntry(tool="g", address="b", format="c", path="q")],
        )
        d = viz.to_dict()
        assert len(d["cfgs"]) == 1
        assert len(d["decompilations"]) == 1
        assert d["cfgs"][0]["tool"] == "t"
        assert d["decompilations"][0]["tool"] == "g"

    def test_visualizations_to_dict_roundtrip(self):
        viz = Visualizations(
            cfgs=[CfgEntry(tool="evm-cfg-builder", address=ADDR, format="dot", path="cfg.dot")],
            decompilations=[],
        )
        j = json.dumps(viz.to_dict())
        d = json.loads(j)
        assert d["cfgs"][0]["address"] == ADDR
        assert d["decompilations"] == []


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_bav_subcommand_exists(self):
        import sys
        from unittest.mock import patch as mpatch

        from audit_core.cli import main

        with mpatch.object(sys, "argv", ["audit-core", "bav", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_bytecode_arch_viz_alias(self):
        import sys
        from unittest.mock import patch as mpatch

        from audit_core.cli import main

        with mpatch.object(sys, "argv", ["audit-core", "bytecode-arch-viz", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
