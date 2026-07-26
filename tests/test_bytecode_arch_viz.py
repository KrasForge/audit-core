"""Tests for Phase 1.7.3 — Bytecode-Side Architecture Visualization."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import CfgEntry, DecompilationEntry, Visualizations
from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
    _decompilation_from_stdout,
    _extract_addresses,
    _extract_proxy_pattern,
    _extract_recovered_selectors,
    _valid_address,
    find_bytecode_file,
    run_bytecode_arch_viz,
    run_ethersolve,
    run_ethersplay_disasm,
    run_evm_cfg_builder,
    run_ghidra_evm,
)

# A crafted, non-canonical "address" that would traverse out of the output dir
# if interpolated into a filename unchecked.
BAD_ADDR = "../../pwned"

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

    def test_addressless_artefact_fingerprint_is_not_a_wildcard(self):
        # An artefact-derived AbiFingerprint has no address (it carries `name`),
        # and treating that as a wildcard merged every artefact's selectors into
        # every address's label map — and let one dependency artefact's
        # proxyPattern become the whole target's verdict. (#2757)
        fp = {
            "abiFingerprints": [
                {
                    "address": "",
                    "name": "SomeDependency",
                    "recoveredABI": [
                        {"selector": "0xbb", "name": "baz"},
                    ],
                }
            ]
        }
        assert _extract_recovered_selectors(fp, ADDR) == {}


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

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_rejects_traversal_address(self, mock_w, mock_run, tmp_path):
        # A crafted address must not reach the tool (no path built from it).
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_evm_cfg_builder(tmp_path, out_dir, BAD_ADDR) is None
        mock_run.assert_not_called()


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

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_passes_json_export_flag(self, mock_w, mock_run, tmp_path):
        # EtherSolve's export format is a *mandatory* exclusive group
        # ``(-j | -H | -s | -d)``; without one the real CLI exits on a usage error
        # and writes nothing, which this module reports as "produced no CFG".
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        run_ethersolve(tmp_path, out_dir, ADDR)
        cmd = mock_run.call_args.args[0]
        assert "-j" in cmd, f"no export-format flag in {cmd!r}"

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

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_rejects_traversal_address(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_ethersolve(tmp_path, out_dir, BAD_ADDR) is None
        mock_run.assert_not_called()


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
        mock_run.return_value = _ok("undefined4 entry(void) {\n  return 0;\n}")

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
            return _ok("undefined4 entry(void) {\n  return 0;\n}")

        mock_run.side_effect = side_effect
        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR, bc)
        assert decomp is not None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_rejects_progress_log_as_decomp(self, mock_w, mock_run, tmp_path):
        # analyzeHeadless emits its INFO/WARN progress log to stdout even when
        # EVMDecompile.py recovers nothing; that log must NOT be recorded as
        # decompiled source, and no .c file should be written. (#1823)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok(
            "INFO  Using log config file: /ghidra/support/log4j.xml (LoggingInitialization)\n"
            "INFO  HEADLESS Script Path: /ghidra/scripts (HeadlessAnalyzer)\n"
            "INFO  REPORT: Analysis succeeded for file: /tmp/target (HeadlessAnalyzer)\n"
            "INFO  REPORT: Save succeeded for processed file: /tmp/target (HeadlessAnalyzer)\n"
        )
        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR)
        assert decomp is None
        assert cfg is None
        assert not (out_dir / f"ghidra-decomp-{ADDR}.c").exists()

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_decomp_prefers_script_output_file(self, mock_w, mock_run, tmp_path):
        # When EVMDecompile.py writes the real .c file, use it (not stdout).
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        decomp_file = out_dir / f"ghidra-decomp-{ADDR}.c"

        def side_effect(cmd, cwd, timeout):
            decomp_file.write_text("undefined4 FUN_00000000(void) {\n  return 1;\n}")
            return _ok("INFO  REPORT: Analysis succeeded (HeadlessAnalyzer)\n")

        mock_run.side_effect = side_effect
        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, ADDR)
        assert decomp is not None
        assert decomp.format == "c"
        assert decomp.path == f"ghidra-decomp-{ADDR}.c"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_rejects_traversal_address(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        cfg, decomp = run_ghidra_evm(tmp_path, out_dir, BAD_ADDR)
        assert cfg is None
        assert decomp is None
        mock_run.assert_not_called()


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

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_rejects_traversal_address(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_ethersplay_disasm(tmp_path, out_dir, BAD_ADDR) is None
        mock_run.assert_not_called()


# ── address / decompilation helpers ─────────────────────────────────────────


class TestValidAddress:
    def test_accepts_canonical(self):
        assert _valid_address(ADDR)
        assert _valid_address(ADDR.upper().replace("0X", "0x"))

    def test_rejects_traversal(self):
        assert not _valid_address(BAD_ADDR)

    def test_rejects_short_and_nonhex(self):
        assert not _valid_address("0x1234")
        assert not _valid_address("0x" + "g" * 40)
        assert not _valid_address("1234567890abcdef1234567890abcdef12345678")

    def test_rejects_non_string(self):
        assert not _valid_address(None)
        assert not _valid_address(123)


class TestDecompilationFromStdout:
    def test_pure_ghidra_log_is_rejected(self):
        log = (
            "INFO  Using log config file (LoggingInitialization)\n"
            "WARN  Something (HeadlessAnalyzer)\n"
            "INFO  REPORT: Analysis succeeded (HeadlessAnalyzer)\n"
        )
        assert _decompilation_from_stdout(log) == ""

    def test_real_c_is_kept(self):
        assert "return 0;" in _decompilation_from_stdout(
            "undefined4 entry(void) {\n  return 0;\n}"
        )

    def test_c_amid_log_lines_is_extracted(self):
        mixed = (
            "INFO  REPORT: Analysis succeeded (HeadlessAnalyzer)\n"
            "undefined4 entry(void) {\n"
            "  return 0;\n"
            "}\n"
        )
        out = _decompilation_from_stdout(mixed)
        assert "entry(void)" in out
        assert "REPORT" not in out

    def test_empty(self):
        assert _decompilation_from_stdout("") == ""


# ── orchestrator ───────────────────────────────────────────────────────────


class TestRunBytecodeArchViz:
    def _scope_one(self) -> dict:
        return {"chains": [{"chainId": 1, "addresses": [ADDR]}]}

    def _scope_two(self) -> dict:
        return {"chains": [{"chainId": 1, "addresses": [ADDR, ADDR2]}]}

    @staticmethod
    def _with_bytecode(repo, *addresses: str):
        """Give the repo a local .bin per address.

        Every tool this module drives takes a FILE, so an address with no
        bytecode is now skipped with a recorded reason rather than having the
        bare 42-char address handed to `analyzeHeadless -import`. (#2761)
        """
        (repo / "bytecode").mkdir(parents=True, exist_ok=True)
        for addr in addresses:
            (repo / "bytecode" / f"{addr}.bin").write_text("0x6080604052")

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
        self._with_bytecode(tmp_path, ADDR)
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
        self._with_bytecode(tmp_path, ADDR)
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
        self._with_bytecode(tmp_path, ADDR)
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
        self._with_bytecode(tmp_path, ADDR, ADDR2)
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
        self._with_bytecode(tmp_path, ADDR)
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
        # The prior note is kept, and the skip is recorded alongside it so an
        # empty cfgs/decompilations reads as UNKNOWN rather than clean. (#3028)
        assert viz.notes.startswith("existing note")
        assert "UNKNOWN, not empty" in viz.notes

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

    @patch(f"{MOD}.find_bytecode_file")
    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_skips_malformed_address(self, mock_ecb, mock_es, mock_gh, mock_ep, mock_find, tmp_path):
        # A crafted address from scope.json must be skipped before any path
        # (or bytecode lookup) is built from it. (#1823)
        scope = {"addresses": [BAD_ADDR]}
        viz = run_bytecode_arch_viz(
            tmp_path, scope, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert viz.cfgs == []
        assert viz.decompilations == []
        mock_find.assert_not_called()
        mock_ecb.assert_not_called()
        # And nothing was written outside the visualization dir.
        assert not (tmp_path.parent / "pwned.dot").exists()

    @patch(f"{MOD}.find_bytecode_file")
    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_valid_and_malformed_mixed(self, mock_ecb, mock_es, mock_gh, mock_ep, mock_find, tmp_path):
        self._with_bytecode(tmp_path, ADDR)
        mock_find.return_value = tmp_path / "bytecode" / f"{ADDR}.bin"
        scope = {"addresses": [BAD_ADDR, ADDR]}
        run_bytecode_arch_viz(
            tmp_path, scope, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        # Only the canonical address reaches the tool runners.
        assert mock_ecb.call_count == 1
        assert mock_ecb.call_args[0][2] == ADDR

    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_writes_cfg_labels_from_fingerprint(self, mock_ecb, mock_es, mock_gh, mock_ep, tmp_path):
        self._with_bytecode(tmp_path, ADDR)
        # The recovered selector→name mapping + proxy pattern are actually wired
        # in: a cfg-labels.json sidecar is produced for labeling the CFGs. (#1823)
        fingerprint = {
            "proxyPattern": "UUPS",
            "abiFingerprints": [
                {
                    "address": ADDR,
                    "recoveredABI": [
                        {"selector": "0xa9059cbb", "name": "transfer"},
                    ],
                }
            ],
        }
        run_bytecode_arch_viz(
            tmp_path, self._scope_one(), fingerprint, {},
            output_dir=tmp_path, skip_tools=False,
        )
        labels_file = tmp_path / "visualizations" / "cfg-labels.json"
        assert labels_file.exists()
        data = json.loads(labels_file.read_text())
        # Keyed per (address, chain): the same address on two chains used to
        # overwrite its own outputs while still emitting two entries. (#3021)
        key = f"{ADDR}-chain1"
        assert data[key]["address"] == ADDR
        assert data[key]["chainId"] == 1
        assert data[key]["proxyPattern"] == "UUPS"
        assert data[key]["selectors"] == {"0xa9059cbb": "transfer"}

    @patch(f"{MOD}.find_bytecode_file", return_value=None)
    @patch(f"{MOD}.run_ethersplay_disasm", return_value=None)
    @patch(f"{MOD}.run_ghidra_evm", return_value=(None, None))
    @patch(f"{MOD}.run_ethersolve", return_value=None)
    @patch(f"{MOD}.run_evm_cfg_builder", return_value=None)
    def test_no_labels_without_enrichment(self, mock_ecb, mock_es, mock_gh, mock_ep, mock_find, tmp_path):
        # No selectors and no proxy pattern → no sidecar written.
        run_bytecode_arch_viz(
            tmp_path, self._scope_one(), {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert not (tmp_path / "visualizations" / "cfg-labels.json").exists()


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


# ── Phase 1 review: bytecode-arch-viz regressions ──────────────────────────

class TestBytecodeArchVizReview:
    def test_placeholder_chain_entry_does_not_suppress_the_fallbacks(self):
        # `scope.target.addresses` / flat `scope.addresses` were gated on the
        # RAW results list, so a placeholder chain entry (`addresses: {"vault":
        # ""}` — the p0 template ships `addresses: {}`) appended an
        # empty-address row that suppressed both fallbacks and was then removed
        # by the final filter, leaving nothing to analyse. (#3006)
        from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
            _extract_addresses,
        )

        scope = {"chains": [{"chainId": 1, "addresses": {"vault": ""}}],
                 "addresses": [ADDR]}
        assert [r["address"] for r in _extract_addresses(scope)] == [ADDR]

    def test_null_address_in_fingerprint_does_not_raise(self):
        # `.get("address", "")` uses the default only when the KEY IS ABSENT, so
        # a present-but-null address returned None and `.lower()` raised —
        # aborting the phase during label enrichment, i.e. after minutes of
        # ghidra work, with visualizations.json never written. (#3009)
        from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
            _extract_recovered_selectors,
        )

        fingerprint = {"abiFingerprints": [
            {"address": None, "recoveredABI": [
                {"selector": "0xdeadbeef", "name": "other"}]},
            {"address": ADDR, "recoveredABI": [
                {"selector": "0xa9059cbb", "name": "transfer"}]},
        ]}
        # No raise, and the null entry does not leak into this address's map.
        assert _extract_recovered_selectors(fingerprint, ADDR) == {
            "0xa9059cbb": "transfer"}

    def test_ghidra_report_lines_are_stripped(self):
        # `REPORT:` carried a trailing `\b`, and `:` is a non-word character, so
        # the boundary only held before a word character — the normal
        # `REPORT: <text>` form never matched. The line then passed the
        # C-like-token gate (it has `;` and `:`), so visualizations.json claimed
        # a decompilation for an address where nothing was decompiled. (#3012)
        from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
            _decompilation_from_stdout,
        )

        log = (
            "INFO  Analyzing...\n"
            "REPORT: Analysis succeeded for file: /tmp/x.bin ; project deleted\n"
        )
        assert _decompilation_from_stdout(log) == ""
        real = log + "uint256 function_a9059cbb(address to) { return 1; }\n"
        assert "function_a9059cbb" in _decompilation_from_stdout(real)

    def test_ethersplay_usage_text_is_not_a_disassembly(self, tmp_path):
        # `if result.stdout.strip():` accepted ANY stdout, and the exit code was
        # never consulted, so an `ethersplay: error: unrecognized arguments`
        # usage message was written out and recorded as a DecompilationEntry —
        # p1.7.5 and the report then counted it as recovered coverage. (#3015)
        from audit_core.phases.p1_fingerprinting import bytecode_arch_viz as mod

        usage = ("usage: ethersplay [-h] target\n"
                 "ethersplay: error: unrecognized arguments: -o\n")
        assert mod._looks_like_disassembly(usage) is False
        assert mod._looks_like_disassembly("") is False
        assert mod._looks_like_disassembly(
            "0x00 PUSH1 0x80\n0x02 PUSH1 0x40\n0x04 MSTORE\n") is True

    def test_bytecode_file_choice_is_deterministic(self, tmp_path):
        # `list(repo.rglob(p))[0]` picked an arbitrary match — rglob yields
        # os.scandir order — so a repo holding both the real runtime bytecode
        # and a test stub produced the CFG of one on one machine and the other
        # elsewhere, with nothing in the artifact saying which. (#3018)
        from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
            find_bytecode_file,
        )

        suffix = ADDR[-8:]
        (tmp_path / "deployments" / "mainnet").mkdir(parents=True)
        (tmp_path / "test" / "fixtures").mkdir(parents=True)
        (tmp_path / "deployments" / "mainnet" / f"0x{suffix}.bin").write_text("0x60")
        (tmp_path / "test" / "fixtures" / f"stub-{suffix}.bin").write_text("0x60")
        first = find_bytecode_file(tmp_path, ADDR)
        assert first is not None
        assert find_bytecode_file(tmp_path, ADDR) == first     # stable

        # vendored copies are never chosen
        (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
        (tmp_path / "node_modules" / "pkg" / f"a{suffix}.bin").write_text("0x60")
        assert "node_modules" not in str(find_bytecode_file(tmp_path, ADDR))

    def test_address_with_no_bytecode_is_skipped_with_a_reason(self, tmp_path):
        # Every tool takes a FILE, but with no local .bin/.hex the bare 42-char
        # address was handed to `analyzeHeadless -import`; ghidra reported the
        # import file does not exist and the empty result was logged as
        # "produced no CFG" rather than as an input error, so every
        # bytecode-only target yielded an empty Phase 1.7.3. (#2761)
        from audit_core.phases.p1_fingerprinting import bytecode_arch_viz as mod

        with patch(f"{MOD}.which", return_value=False):
            viz = mod.run_bytecode_arch_viz(
                tmp_path, {"chains": [{"chainId": 1, "addresses": [ADDR]}]},
                {}, {}, output_dir=tmp_path, skip_tools=False,
            )
        assert viz.cfgs == []
        assert "no bytecode" in viz.notes

    def test_same_address_on_two_chains_does_not_collide(self, tmp_path):
        # Keying artifacts on the address alone made an ordinary CREATE2 deploy
        # overwrite its own outputs while still emitting two entries, so a
        # reviewer comparing the mainnet and Optimism CFGs to spot a
        # chain-specific divergence saw the same graph twice. (#3021)
        from audit_core.phases.p1_fingerprinting import bytecode_arch_viz as mod

        (tmp_path / "bytecode").mkdir()
        (tmp_path / "bytecode" / f"{ADDR}.bin").write_text("0x60")
        seen: list[str] = []

        def _spy(_repo, _out, slot, _bc=None):
            seen.append(slot)
            return CfgEntry(tool="evm-cfg-builder", address=slot,
                            format="dot", path=f"{slot}.dot")

        with patch(f"{MOD}.run_evm_cfg_builder", side_effect=_spy), \
                patch(f"{MOD}.run_ethersolve", return_value=None), \
                patch(f"{MOD}.run_ghidra_evm", return_value=(None, None)), \
                patch(f"{MOD}.run_ethersplay_disasm", return_value=None):
            mod.run_bytecode_arch_viz(
                tmp_path,
                {"chains": [{"chainId": 1, "addresses": [ADDR]},
                            {"chainId": 10, "addresses": [ADDR]}]},
                {}, {}, output_dir=tmp_path, skip_tools=False,
            )
        assert seen == [f"{ADDR}-chain1", f"{ADDR}-chain10"]
        assert len(set(seen)) == 2

    def test_proxy_pattern_is_per_address(self):
        # `_extract_proxy_pattern` returned the first non-empty pattern across
        # ALL abiFingerprints and the orchestrator stamped it onto every
        # address, so a reviewer reading the labelled CFG of a plain
        # implementation contract was told it is a UUPS proxy. (#3024)
        from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
            _extract_proxy_pattern,
        )

        fingerprint = {"abiFingerprints": [
            {"address": ADDR, "proxyPattern": "UUPS"},
            {"address": ADDR2, "proxyPattern": ""},
        ]}
        assert _extract_proxy_pattern(fingerprint, ADDR) == "UUPS"
        assert _extract_proxy_pattern(fingerprint, ADDR2) == ""
        # an address with no entry at all still inherits the target-wide value
        assert _extract_proxy_pattern(
            {"proxyPattern": "Transparent"}, ADDR) == "Transparent"

    def test_rerun_preserves_every_viz_field(self, tmp_path):
        # The preservation loop enumerated only five keys, silently dropping
        # `flattenedFiles` and `dfgs`, and replaced cfgs/decompilations with the
        # usually-empty fresh result — so a re-run with the four binaries absent
        # (or the `--skip-tools` the p1 lead uses routinely) wiped everything a
        # previous run produced, with no reason recorded. (#3028)
        from audit_core.phases.p1_fingerprinting import bytecode_arch_viz as mod

        existing = {
            "callGraphs": [{"tool": "surya", "scope": "all", "format": "dot",
                            "path": "cg.dot"}],
            "flattenedFiles": [{"tool": "forge", "scope": "all",
                                "format": "sol", "path": "flat.sol"}],
            "dfgs": [{"tool": "heimdall", "address": ADDR, "format": "dot",
                      "path": "dfg.dot"}],
            "cfgs": [{"tool": "evm-cfg-builder", "address": ADDR,
                      "format": "dot", "path": "old.dot"}],
            "decompilations": [{"tool": "ghidra-evm", "address": ADDR,
                                "format": "c", "path": "old.c"}],
            "notes": "",
        }
        viz = mod.run_bytecode_arch_viz(
            tmp_path, {}, {}, existing, output_dir=tmp_path, skip_tools=True,
        )
        assert len(viz.callGraphs) == 1
        assert len(viz.flattenedFiles) == 1
        assert len(viz.dfgs) == 1
        assert len(viz.cfgs) == 1              # not wiped
        assert len(viz.decompilations) == 1
        assert "carried forward" in viz.notes
        assert "UNKNOWN, not empty" in viz.notes
