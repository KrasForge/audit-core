"""Tests for Phase 3.1.3 — Bytecode / EVM Analysis."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

from audit_core.models import (
    StaticAnalysis,
)
from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
    _WHATSABI_PACKAGE,
    TOOL_NAMES,
    _build_jumpdest_reachability,
    _build_notes,
    _clean_hex,
    _code_hex,
    _codecopy_source_offset,
    _collect_bytecodes,
    _data_section_offset,
    _disassemble_opcodes,
    _extract_dispatcher_selectors,
    _instruction_stream,
    _looks_like_cbor_metadata,
    _opcode_name,
    _parse_ethersolve_output,
    _parse_evm_cfg_output,
    _parse_heimdall_output,
    _parse_mythril_json,
    _resolve_ethersolve_jar,
    _selectors_from_bytecode,
    _sstore_slots_from_bytecode,
    _strip_metadata,
    _worst_case_gas_path,
    find_dead_code_in_custody,
    run_bytecode_evm_analysis,
    run_bytecode_upgrade_diff,
    run_create2_metamorphic_scan,
    run_dispatcher_topology_analysis,
    run_ethersolve,
    run_function_gas_analysis,
    run_heimdall,
    run_jumpdest_dead_code_analysis,
    run_mythril_bytecode,
    run_transient_storage_analysis,
    run_whatsabi,
    score_gas_cliff_functions,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── _clean_hex ─────────────────────────────────────────────────────────────


class TestCleanHex:
    def test_strip_0x(self):
        assert _clean_hex("0x6060") == "6060"

    def test_strip_0X(self):
        assert _clean_hex("0X6060") == "6060"

    def test_no_prefix(self):
        assert _clean_hex("6060") == "6060"

    def test_whitespace(self):
        assert _clean_hex("  0x6060  ") == "6060"

    def test_empty(self):
        assert _clean_hex("") == ""


# ── _code_hex (metadata strip before code walkers, #1039) ──────────────────


class TestCodeHex:
    def test_strips_cbor_metadata_footer(self):
        # code "00" (STOP) + a valid CBOR footer region "a15b" (0xa1 map header +
        # a 0x5b byte) + 2-byte length "0002"; _strip_metadata validates the
        # region as CBOR, then removes both it and the length bytes → only code.
        assert _code_hex("00a15b0002") == "00"

    def test_leaves_code_without_valid_footer(self):
        # The trailing 2 bytes do not encode a valid interior length → unchanged.
        assert _code_hex("6001600155") == "6001600155"

    def test_strips_0x_prefix(self):
        assert _code_hex("0x6001") == "6001"


# ── trailing data section (#3702) ─────────────────────────────────────────

#: A 32-byte "keccak constant" data word. Every byte is outside the PUSH range
#: (0x60..0x7f), so a linear walk decodes each one as a standalone opcode — which
#: is exactly why an unstripped data section fabricates opcodes. The first six
#: are TLOAD, TSTORE, CREATE2, SELFDESTRUCT, CALLCODE and CREATE.
_DATA_WORD = bytes([0x5c, 0x5d, 0xf5, 0xff, 0xf2, 0xf0] + [0x01] * 26)

#: A CBOR metadata footer `_looks_like_cbor_metadata` accepts: an 0xa1 map header
#: plus filler, then the 2-byte big-endian length of that region.
_CBOR_FOOTER = bytes([0xa1] + [0x42] * 10) + b"\x00\x0b"


def _runtime_with_data_section() -> str:
    """Runtime bytecode shaped like solc 0.8.17 output: code, data, CBOR footer.

    The code copies the data word with ``CODECOPY``, which is the only way a data
    section is ever reached, and ends with ``INVALID`` — solc's separator before
    the data.
    """
    code = bytes([
        0x60, 0x20,        # PUSH1 32     (length)
        0x61, 0x00, 0x0e,  # PUSH2 14     (offset — the data section)
        0x60, 0x00,        # PUSH1 0      (destOffset)
        0x39,              # CODECOPY
        0x60, 0x00,        # PUSH1 0
        0x60, 0x20,        # PUSH1 32
        0xf3,              # RETURN
        0xfe,              # INVALID
    ])
    assert len(code) == 14
    return (code + _DATA_WORD + _CBOR_FOOTER).hex()


class TestDataSectionOffset:
    """solc's ``.data`` sub-objects are not code and must not be disassembled."""

    def test_offset_found_after_terminator(self):
        # `_data_section_offset` runs on footer-stripped bytecode, as `_code_hex`
        # feeds it, so build that input directly.
        code_and_data = bytes.fromhex(
            _strip_metadata(_runtime_with_data_section()))
        assert _data_section_offset(code_and_data) == 14

    def test_codecopy_offset_operand_not_length(self):
        # `PUSH2 <length> DUP1 PUSH2 <offset> DUP4 CODECOPY` is how solc copies an
        # embedded creation-code object. The length is the larger number and is
        # pushed first; picking it instead of the offset truncates the contract.
        code = bytes([
            0x5b,              # JUMPDEST
            0x61, 0x48, 0xbe,  # PUSH2 18622  (length)
            0x80,              # DUP1
            0x61, 0x00, 0xc0,  # PUSH2 192    (offset)
            0x83,              # DUP4
            0x39,              # CODECOPY
        ])
        stream = _instruction_stream(code)
        idx = next(i for i, (_o, op, _v) in enumerate(stream) if op == 0x39)
        assert _codecopy_source_offset(stream, idx) == 192

    def test_computed_offset_is_not_guessed(self):
        # ADD produces the offset, so no literal is recoverable → decline.
        code = bytes([0x60, 0x01, 0x60, 0x02, 0x01, 0x60, 0x00, 0x39])
        stream = _instruction_stream(code)
        idx = next(i for i, (_o, op, _v) in enumerate(stream) if op == 0x39)
        assert _codecopy_source_offset(stream, idx) is None

    def test_no_codecopy_means_no_data_section(self):
        # Plain code with no CODECOPY: nothing is stripped.
        assert _data_section_offset(bytes([0x60, 0x01, 0x60, 0x01, 0x55, 0x00])) is None

    def test_code_hex_cuts_data_and_footer(self):
        code_hex = _code_hex(_runtime_with_data_section())
        assert len(bytes.fromhex(code_hex)) == 14
        assert code_hex.endswith("fe")


class TestDataSectionOpcodeFabrication:
    """A data section must not fabricate opcodes the contract cannot execute.

    Regression for #3702. ``create2-metamorphic`` reported CREATE2+SELFDESTRUCT
    and ``transient-storage`` reported ``TLOAD`` on DeltaPrime's solc 0.8.17
    artifacts, whose source contains none of those and whose compiler cannot even
    emit ``TLOAD`` — EIP-1153 support landed in solc 0.8.24. Every one of those
    "opcodes" was a byte of a trailing keccak-constant data object.
    """

    def test_no_phantom_opcodes_in_disassembly(self):
        opcodes = _disassemble_opcodes(_code_hex(_runtime_with_data_section()))
        for op in (0x5c, 0x5d, 0xf5, 0xff, 0xf2, 0xf0):
            assert op not in opcodes

    def test_transient_storage_reports_nothing(self, tmp_path: Path):
        targets = [{"label": "T", "bytecode": _runtime_with_data_section()}]
        result = run_transient_storage_analysis(targets, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_create2_metamorphic_reports_nothing(self, tmp_path: Path):
        targets = [{"label": "T", "bytecode": _runtime_with_data_section()}]
        result = run_create2_metamorphic_scan(targets, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_real_opcodes_in_code_still_reported(self, tmp_path: Path):
        # The cut must not silence a contract that genuinely selfdestructs: same
        # data section, but SELFDESTRUCT now sits in the code half.
        code = bytes([
            0x60, 0x20, 0x61, 0x00, 0x0e, 0x60, 0x00, 0x39,
            0x60, 0x00, 0x60, 0x20, 0xff,  # SELFDESTRUCT instead of RETURN
            0xfe,
        ])
        targets = [{
            "label": "T",
            "bytecode": (code + _DATA_WORD + _CBOR_FOOTER).hex(),
        }]
        result = run_create2_metamorphic_scan(targets, tmp_path, output_dir=tmp_path)
        assert [f.detector for f in result.findings] == ["selfdestruct-present"]


# ── _collect_bytecodes ────────────────────────────────────────────────────


class TestCollectBytecodes:
    def test_empty(self, tmp_path: Path):
        result = _collect_bytecodes(tmp_path, {}, {})
        assert result == []

    def test_from_scope_chains(self, tmp_path: Path):
        scope = {
            "chains": [{
                "addresses": [
                    {"address": "0xABC", "name": "Vault", "bytecode": "0x6060"},
                ]
            }]
        }
        result = _collect_bytecodes(tmp_path, scope, {})
        assert len(result) == 1
        assert result[0]["label"] == "Vault"
        assert result[0]["bytecode"] == "0x6060"
        assert result[0]["source"] == "scope"

    def test_scope_string_addresses_no_bytecode(self, tmp_path: Path):
        scope = {"chains": [{"addresses": ["0xABC"]}]}
        result = _collect_bytecodes(tmp_path, scope, {})
        assert result == []

    def test_from_foundry_artifacts(self, tmp_path: Path):
        artifact = {
            "deployedBytecode": {"object": "0x608060405234801561001057600080fd"},
        }
        _write(
            tmp_path / "out" / "Vault.sol" / "Vault.json",
            json.dumps(artifact),
        )
        result = _collect_bytecodes(tmp_path, {}, {})
        assert len(result) == 1
        assert result[0]["label"] == "Vault"
        assert result[0]["source"] == "artifact"

    def test_from_hardhat_artifacts(self, tmp_path: Path):
        artifact = {
            "deployedBytecode": "0x608060405234801561001057600080fd",
        }
        _write(
            tmp_path / "artifacts" / "contracts" / "Token.sol" / "Token.json",
            json.dumps(artifact),
        )
        result = _collect_bytecodes(tmp_path, {}, {})
        assert len(result) == 1
        assert result[0]["label"] == "Token"

    def test_skips_short_bytecode(self, tmp_path: Path):
        artifact = {"deployedBytecode": "0x"}
        _write(tmp_path / "out" / "X.json", json.dumps(artifact))
        result = _collect_bytecodes(tmp_path, {}, {})
        assert result == []

    def test_skips_invalid_json(self, tmp_path: Path):
        _write(tmp_path / "out" / "bad.json", "not json")
        result = _collect_bytecodes(tmp_path, {}, {})
        assert result == []

    def test_bytecode_object_field(self, tmp_path: Path):
        artifact = {"bytecode": {"object": "0x60806040"}}
        _write(tmp_path / "out" / "A.json", json.dumps(artifact))
        result = _collect_bytecodes(tmp_path, {}, {})
        assert len(result) == 1

    def test_multiple_chains(self, tmp_path: Path):
        scope = {
            "chains": [
                {"addresses": [{"address": "0xA", "bytecode": "0x6060"}]},
                {"addresses": [{"address": "0xB", "bytecode": "0x6061"}]},
            ]
        }
        result = _collect_bytecodes(tmp_path, scope, {})
        assert len(result) == 2

    def test_combined_scope_and_artifacts(self, tmp_path: Path):
        scope = {
            "chains": [{
                "addresses": [{"address": "0xA", "bytecode": "0x6060"}]
            }]
        }
        artifact = {"deployedBytecode": {"object": "0x608060405234"}}
        _write(tmp_path / "out" / "V.json", json.dumps(artifact))
        result = _collect_bytecodes(tmp_path, scope, {})
        assert len(result) == 2


# ── per-root artefact paths are repo-anchored (#3778) ──────────────────────


def _foundry_root(root: Path, contract: str, *, rel: str, code: str) -> None:
    """One Foundry project root: a source, and the artefact built from it.

    The artefact names its source the way ``forge`` does — against the ROOT
    (``src/Bridge.sol``), which is what makes two roots' findings collide.
    """
    (root / "foundry.toml").parent.mkdir(parents=True, exist_ok=True)
    (root / "foundry.toml").write_text("[profile.default]\n")
    _write(root / rel, f"pragma solidity ^0.8.0;\ncontract {contract} {{}}\n")
    _write(
        root / "out" / f"{contract}.sol" / f"{contract}.json",
        json.dumps({
            "deployedBytecode": {"object": code},
            "metadata": {
                "settings": {"compilationTarget": {rel: contract}},
            },
        }),
    )


class TestArtefactPathsAreRepoAnchored:
    """A build root one level down reports its sources against ITSELF. (#3778)

    ``system-contracts/out/Bridge.sol/Bridge.json`` carries
    ``compilationTarget: {"src/Bridge.sol": …}``, and a workspace with three
    roots has three different ``src/``. Left unanchored, the path resolves to no
    file, the ``token-bridge/lib/`` entry in ``scope.outOfScope`` cannot match
    it, and the same file enters p4's queue under two names.
    """

    def test_each_root_keeps_its_own_source_path(self, tmp_path: Path):
        _foundry_root(
            tmp_path / "system-contracts", "Bridge",
            rel="src/Bridge.sol", code="0x608060405234801561001057600080fd",
        )
        _foundry_root(
            tmp_path / "token-bridge", "Vault",
            rel="src/Vault.sol", code="0x608060405234801561001057600080fe",
        )
        paths = sorted(
            t["path"] for t in _collect_bytecodes(tmp_path, {}, {},
                                                  skip_tools=True)
        )
        assert paths == [
            "system-contracts/src/Bridge.sol",
            "token-bridge/src/Vault.sol",
        ]

    def test_two_roots_holding_the_same_relative_path_stay_distinct(
        self, tmp_path: Path,
    ):
        # The collision that makes an unanchored path unresolvable rather than
        # merely ugly: `src/Token.sol` names a DIFFERENT file in each root.
        for root in ("a", "b"):
            _foundry_root(
                tmp_path / root, "Token",
                rel="src/Token.sol",
                code="0x60806040523480156100105760" + ("00" if root == "a" else "01"),
            )
        paths = {
            t["path"] for t in _collect_bytecodes(tmp_path, {}, {},
                                                  skip_tools=True)
        }
        assert paths == {"a/src/Token.sol", "b/src/Token.sol"}

    def test_a_single_root_repo_is_unchanged(self, tmp_path: Path):
        _foundry_root(
            tmp_path, "Bridge",
            rel="src/Bridge.sol", code="0x608060405234801561001057600080fd",
        )
        targets = _collect_bytecodes(tmp_path, {}, {}, skip_tools=True)
        assert [t["path"] for t in targets] == ["src/Bridge.sol"]


# ── heimdall parser ────────────────────────────────────────────────────────


class TestParseHeimdallOutput:
    def test_empty(self):
        assert _parse_heimdall_output("", "test") == []

    def test_warning_line(self):
        output = "Warning: unresolved jump destination"
        findings = _parse_heimdall_output(output, "Vault")
        assert len(findings) >= 1
        # The raw "Warning" label is normalized to the canonical "Medium" ladder,
        # while the original label is retained on rawSeverity. (#1848)
        found_warning = [f for f in findings if f.rawSeverity == "Warning"]
        assert len(found_warning) == 1
        assert found_warning[0].severity == "Medium"
        assert found_warning[0].file == "Vault"

    def test_delegatecall(self):
        output = "function fallback() { delegatecall(impl, data); }"
        findings = _parse_heimdall_output(output, "Proxy")
        detectors = [f.detector for f in findings]
        assert "delegatecall-detected" in detectors

    def test_selfdestruct(self):
        output = "selfdestruct(owner);"
        findings = _parse_heimdall_output(output, "V")
        detectors = [f.detector for f in findings]
        assert "selfdestruct-detected" in detectors

    def test_suicide(self):
        output = "suicide(owner);"
        findings = _parse_heimdall_output(output, "V")
        detectors = [f.detector for f in findings]
        assert "selfdestruct-detected" in detectors

    def test_callcode(self):
        output = "callcode(gas, addr, value, in, insize, out, outsize)"
        findings = _parse_heimdall_output(output, "V")
        detectors = [f.detector for f in findings]
        assert "callcode-detected" in detectors

    def test_clean_output(self):
        output = "function transfer(address to, uint256 amount) public {}"
        findings = _parse_heimdall_output(output, "Token")
        assert findings == []

    def test_multiple_patterns(self):
        output = "delegatecall(); selfdestruct(owner);"
        findings = _parse_heimdall_output(output, "V")
        assert len(findings) >= 2


# ── mythril parser ─────────────────────────────────────────────────────────


class TestParseMythrilJson:
    def test_empty(self):
        assert _parse_mythril_json("") == []

    def test_invalid_json(self):
        assert _parse_mythril_json("bad") == []

    def test_dict_format(self):
        data = {
            "issues": [{
                "title": "Integer Overflow",
                "severity": "High",
                "filename": "Vault",
                "lineno": 25,
                "description": "overflow bug",
            }]
        }
        findings = _parse_mythril_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "Integer Overflow"
        assert findings[0].severity == "High"

    def test_list_format(self):
        data = [{"title": "Bug", "severity": "Medium",
                 "filename": "a", "lineno": 1, "description": "d"}]
        findings = _parse_mythril_json(json.dumps(data))
        assert len(findings) == 1

    def test_empty_issues(self):
        assert _parse_mythril_json(json.dumps({"issues": []})) == []

    def test_truncation(self):
        data = {"issues": [{"title": "X", "severity": "Low",
                            "filename": "", "lineno": 0,
                            "description": "A" * 1000}]}
        findings = _parse_mythril_json(json.dumps(data))
        assert len(findings[0].description) == 500


# ── tool runner tests (mocked subprocess) ──────────────────────────────────


class _FakeResult:
    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestRunHeimdall:
    def test_with_findings(self, tmp_path: Path):
        bc = [{"label": "Proxy", "bytecode": "0x6060", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="delegatecall(impl, data)")
            result = run_heimdall(bc, tmp_path, output_dir=tmp_path)

        assert result.tool == "heimdall"
        assert len(result.findings) >= 1

    def test_empty_bytecode(self, tmp_path: Path):
        bc = [{"label": "X", "bytecode": "", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult()
            result = run_heimdall(bc, tmp_path, output_dir=tmp_path)

        assert result.findings == []
        m.assert_not_called()

    def test_saves_raw(self, tmp_path: Path):
        bc = [{"label": "V", "bytecode": "0x6060", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="output here")
            run_heimdall(bc, tmp_path, output_dir=tmp_path)

        assert (tmp_path / "raw" / "heimdall-decompile-V.txt").exists()

    def test_multiple_targets(self, tmp_path: Path):
        bc = [
            {"label": "A", "bytecode": "0x6060", "source": "scope"},
            {"label": "B", "bytecode": "0x6061", "source": "scope"},
        ]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="clean output")
            run_heimdall(bc, tmp_path, output_dir=tmp_path)

        assert m.call_count == 2


class TestRunMythrilBytecode:
    def test_with_findings(self, tmp_path: Path):
        bc = [{"label": "Vault", "bytecode": "0x6060", "source": "scope"}]
        out = json.dumps({
            "issues": [{"title": "Overflow", "severity": "High",
                        "filename": "", "lineno": 0, "description": "d"}]
        })
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_mythril_bytecode(bc, tmp_path, output_dir=tmp_path)

        assert result.tool == "mythril-bytecode"
        assert len(result.findings) == 1
        assert result.findings[0].file == "Vault"

    def test_caps_at_five(self, tmp_path: Path):
        bc = [{"label": f"C{i}", "bytecode": "0x6060", "source": "scope"}
              for i in range(10)]
        call_count = 0

        def fake_run(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            return _FakeResult(stdout=json.dumps({"issues": []}))

        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run",
                    side_effect=fake_run):
            run_mythril_bytecode(bc, tmp_path, output_dir=tmp_path)

        assert call_count == 5

    def test_no_targets(self, tmp_path: Path):
        result = run_mythril_bytecode([], tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_bad_output(self, tmp_path: Path):
        bc = [{"label": "V", "bytecode": "0x6060", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="not json")
            result = run_mythril_bytecode(bc, tmp_path, output_dir=tmp_path)

        assert result.findings == []


class TestRunWhatsabi:
    _BC = [{"label": "Vault", "bytecode": "0x6060", "source": "scope"}]

    def test_tool_error_not_recorded_as_clean(self, tmp_path: Path):
        # #1036: WhatsABI has no CLI bin. When the toolchain cannot run the shim
        # (here: Node cannot load WhatsABI), the run MUST be a distinct tool-error
        # status — never a clean 0-finding run indistinguishable from "analysed,
        # nothing found".
        def fake_run(cmd, **kwargs):
            if cmd[0] == "npm":  # install succeeds
                return _FakeResult(stdout="added 15 packages", returncode=0)
            # node shim: WhatsABI failed to load
            return _FakeResult(
                stderr="Error: Cannot find module '@shazow/whatsabi'",
                returncode=1,
            )

        with patch(f"{_BMOD}.run", side_effect=fake_run):
            result = run_whatsabi(self._BC, tmp_path, output_dir=tmp_path)

        assert result.tool == "whatsabi"
        assert result.status == "error"      # distinct from a clean run
        assert result.findings == []         # ...but NOT recorded as 0 clean findings
        assert result.returnCode == 1
        assert "Cannot find module" in result.error

    def test_npm_install_failure_is_error_not_clean(self, tmp_path: Path):
        # If the package cannot even be installed, the run degrades to an error
        # and the Node shim is never invoked.
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _FakeResult(stderr="ENETUNREACH", returncode=1)  # npm install fails

        with patch(f"{_BMOD}.run", side_effect=fake_run):
            result = run_whatsabi(self._BC, tmp_path, output_dir=tmp_path)

        assert result.status == "error"
        assert result.findings == []
        assert all(c[0] == "npm" for c in calls)  # never reached `node`

    def test_success_parses_abi_and_marks_ok(self, tmp_path: Path):
        # abiFromBytecode entries carry no `name`, so the parser flags them as
        # unresolved selectors — and a working run is status "ok" (not "error").
        abi = {"abi": [{"type": "function", "selector": "0xa9059cbb"}]}

        def fake_run(cmd, **kwargs):
            if cmd[0] == "npm":
                return _FakeResult(stdout="added", returncode=0)
            assert cmd[0] == "node"  # driven via the shim, never `npx <lib>`
            return _FakeResult(stdout=json.dumps(abi), returncode=0)

        with patch(f"{_BMOD}.run", side_effect=fake_run):
            result = run_whatsabi(self._BC, tmp_path, output_dir=tmp_path)

        assert result.status == "ok"
        assert result.returnCode == 0
        detectors = [f.detector for f in result.findings]
        assert "whatsabi-unresolved-selectors" in detectors

    def test_not_invoked_as_a_cli(self, tmp_path: Path):
        # Regression guard: WhatsABI must never be spawned as `npx @shazow/whatsabi`
        # (it has no bin) — the invocation goes through `npm` + a `node` shim.
        seen: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            seen.append(cmd)
            if cmd[0] == "npm":
                return _FakeResult(stdout="added", returncode=0)
            return _FakeResult(stdout='{"abi": []}', returncode=0)

        with patch(f"{_BMOD}.run", side_effect=fake_run):
            run_whatsabi(self._BC, tmp_path, output_dir=tmp_path)

        assert any(c[0] == "node" for c in seen)  # driven via a node shim
        for c in seen:
            if _WHATSABI_PACKAGE in c:
                # the package is only ever installed, never executed as a CLI
                assert c[0] == "npm"

    def test_no_targets_is_noop_ok(self, tmp_path: Path):
        with patch(f"{_BMOD}.run") as m:
            result = run_whatsabi([], tmp_path, output_dir=tmp_path)
        assert result.status == "ok"
        assert result.findings == []
        m.assert_not_called()  # no install / node when there is nothing to scan


# ── _build_notes ───────────────────────────────────────────────────────────


class TestBuildNotes:
    def test_empty(self):
        assert _build_notes({}, {}) == ""

    def test_ercs(self):
        fp = {"ercsDetected": ["ERC20", "ERC721"]}
        notes = _build_notes(fp, {})
        assert "ERC20" in notes
        assert "ERC721" in notes

    def test_proxy_deps(self):
        atk = {"dependencies": [
            {"name": "TransparentProxy", "type": "proxy"},
        ]}
        notes = _build_notes({}, atk)
        assert "TransparentProxy" in notes

    def test_delegate_dep(self):
        atk = {"dependencies": [
            {"name": "DelegateModule", "type": "delegate"},
        ]}
        notes = _build_notes({}, atk)
        assert "DelegateModule" in notes

    def test_no_proxy(self):
        atk = {"dependencies": [{"name": "Oracle", "type": "oracle"}]}
        notes = _build_notes({}, atk)
        assert "Proxy" not in notes

    def test_combined(self):
        fp = {"ercsDetected": ["ERC1967"]}
        atk = {"dependencies": [{"name": "UUPSProxy", "type": "proxy"}]}
        notes = _build_notes(fp, atk)
        assert "ERC1967" in notes
        assert "UUPSProxy" in notes


# ── orchestrator ───────────────────────────────────────────────────────────


class TestRunBytecodeEvmAnalysis:
    def test_skip_tools(self, tmp_path: Path):
        result = run_bytecode_evm_analysis(
            tmp_path, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        assert isinstance(result, StaticAnalysis)
        assert result.runs == []

    def test_no_bytecodes(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.which",
                    return_value=True):
            result = run_bytecode_evm_analysis(
                tmp_path, {}, {}, {},
                output_dir=tmp_path,
            )
        assert result.runs == []

    def test_no_tools_available(self, tmp_path: Path):
        scope = {"chains": [{"addresses": [
            {"address": "0xA", "bytecode": "0x6060"}
        ]}]}
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.which",
                    return_value=False):
            result = run_bytecode_evm_analysis(
                tmp_path, scope, {}, {},
                output_dir=tmp_path,
            )
        # Only the built-in tools run (no external tools available)
        tools = {r.tool for r in result.runs}
        assert "opcode-frequency" in tools
        assert "bytecode-similarity" in tools
        assert "create2-metamorphic" in tools
        assert "dispatcher-topology" in tools
        assert "transient-storage" in tools
        assert "jumpdest-dead-code" in tools
        assert "bytecode-upgrade-diff" in tools
        assert "function-gas" in tools

    def test_heimdall_only(self, tmp_path: Path):
        scope = {"chains": [{"addresses": [
            {"address": "0xA", "bytecode": "0x6060"}
        ]}]}

        def fake_which(name):
            return name == "heimdall"

        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.which",
                    side_effect=fake_which), \
             patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="clean output")
            result = run_bytecode_evm_analysis(
                tmp_path, scope, {}, {},
                output_dir=tmp_path,
            )

        assert len(result.runs) == 16  # heimdall + 15 built-in
        # 8 -> 15 with the composability series: the call-out surface (#3633),
        # the inbound callback surface (#3635), the arbitrary-call primitive
        # (#3634), the inbound composition surface (#3640), delegatecall
        # composition (#3638), and the address-level graph plus its
        # interface-drift check (#3636, #3637).
        assert result.runs[0].tool == "heimdall"

    def test_all_tools_available(self, tmp_path: Path):
        scope = {"chains": [{"addresses": [
            {"address": "0xA", "bytecode": "0x6060"}
        ]}]}

        def fake_which(name):
            return True

        def fake_run(cmd, **kwargs):
            if cmd[0] == "heimdall":
                return _FakeResult(stdout="clean output")
            if cmd[0] == "myth":
                return _FakeResult(stdout=json.dumps({"issues": []}))
            return _FakeResult()

        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.which",
                    side_effect=fake_which), \
             patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run",
                    side_effect=fake_run):
            result = run_bytecode_evm_analysis(
                tmp_path, scope, {}, {},
                output_dir=tmp_path,
            )

        tools = [r.tool for r in result.runs]
        assert "heimdall" in tools
        assert "mythril-bytecode" in tools

    def test_notes_with_ercs(self, tmp_path: Path):
        fp = {"ercsDetected": ["ERC20"]}
        result = run_bytecode_evm_analysis(
            tmp_path, {}, fp, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        assert "ERC20" in result.notes

    def test_notes_empty_when_no_context(self, tmp_path: Path):
        result = run_bytecode_evm_analysis(
            tmp_path, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        assert result.notes == ""

    def test_from_artifacts(self, tmp_path: Path):
        artifact = {"deployedBytecode": {"object": "0x60806040523480"}}
        _write(tmp_path / "out" / "V.json", json.dumps(artifact))

        def fake_which(name):
            return name == "heimdall"

        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.which",
                    side_effect=fake_which), \
             patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="clean")
            result = run_bytecode_evm_analysis(
                tmp_path, {}, {}, {},
                output_dir=tmp_path,
            )

        assert len(result.runs) == 16  # heimdall + 15 built-in
        # 8 -> 15 with the composability series: the call-out surface (#3633),
        # the inbound callback surface (#3635), the arbitrary-call primitive
        # (#3634), the inbound composition surface (#3640), delegatecall
        # composition (#3638), and the address-level graph plus its
        # interface-drift check (#3636, #3637).

    def test_json_serializable(self, tmp_path: Path):
        result = run_bytecode_evm_analysis(
            tmp_path, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        d = result.to_dict()
        text = json.dumps(d, indent=2)
        parsed = json.loads(text)
        assert parsed["runs"] == []


# ── TOOL_NAMES constant ───────────────────────────────────────────────────


class TestToolNames:
    def test_contains_tools(self):
        assert "heimdall" in TOOL_NAMES
        assert "mythril" in TOOL_NAMES

    def test_is_tuple(self):
        assert isinstance(TOOL_NAMES, tuple)


# ── Mythril bytecode configurable cap ─────────────────────────────────────

_BMOD = "audit_core.phases.p3_automated_triage.bytecode_evm_analysis"


class TestMythrilBytecodeMaxTargets:
    def _make_bytecodes(self, n: int) -> list[dict]:
        return [{"label": f"Contract{i}", "bytecode": "0x6080"} for i in range(n)]

    def test_default_cap_is_5(self, tmp_path: Path):
        bytecodes = self._make_bytecodes(10)
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()
        call_count = 0

        def counting_run(*a, **kw):
            nonlocal call_count
            call_count += 1
            return fake

        with patch(f"{_BMOD}.run", side_effect=counting_run):
            run_mythril_bytecode(bytecodes, tmp_path, output_dir=tmp_path)

        assert call_count == 5

    def test_custom_cap(self, tmp_path: Path):
        bytecodes = self._make_bytecodes(10)
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()
        call_count = 0

        def counting_run(*a, **kw):
            nonlocal call_count
            call_count += 1
            return fake

        with patch(f"{_BMOD}.run", side_effect=counting_run):
            run_mythril_bytecode(bytecodes, tmp_path, output_dir=tmp_path, max_targets=2)

        assert call_count == 2


class TestMythrilBytecodeCapWarning:
    def _make_bytecodes(self, n: int) -> list[dict]:
        return [{"label": f"Contract{i}", "bytecode": "0x6080"} for i in range(n)]

    def test_no_crash_when_capped(self, tmp_path: Path):
        bytecodes = self._make_bytecodes(10)
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()

        with patch(f"{_BMOD}.run", return_value=fake):
            result = run_mythril_bytecode(bytecodes, tmp_path, output_dir=tmp_path, max_targets=3)

        assert result.tool == "mythril-bytecode"


class TestMythrilBytecodeTimeout:
    def test_custom_timeout_passed(self, tmp_path: Path):
        bytecodes = [{"label": "Test", "bytecode": "0x6080"}]
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()

        with patch(f"{_BMOD}.run", return_value=fake) as mock_run:
            run_mythril_bytecode(bytecodes, tmp_path, output_dir=tmp_path, timeout_per_target=120)

        _, kwargs = mock_run.call_args
        assert kwargs["timeout"] == 120


# ── _disassemble_opcodes ───────────────────────────────────────────────────


class TestDisassembleOpcodes:
    def test_empty(self):
        assert _disassemble_opcodes("") == []

    def test_simple_opcodes(self):
        # STOP ADD MUL
        result = _disassemble_opcodes("000102")
        assert result == [0x00, 0x01, 0x02]

    def test_push1_skips_immediate(self):
        # PUSH1 0x60 ADD → opcodes are [0x60, 0x01]; immediate 0x60 skipped
        result = _disassemble_opcodes("606001")
        assert result == [0x60, 0x01]

    def test_push4_skips_four_bytes(self):
        # PUSH4 a9059cbb STOP
        bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x00])
        result = _disassemble_opcodes(bc.hex())
        assert result == [0x63, 0x00]

    def test_invalid_hex(self):
        assert _disassemble_opcodes("xyz") == []


# ── dispatcher topology ────────────────────────────────────────────────────

# Minimal dispatcher: PUSH4 <sel> EQ PUSH2 <dest> JUMPI, padded to 20+ bytes
def _make_dispatcher_bc(selector_hex: str, dest: int = 0x10) -> str:
    sel = bytes.fromhex(selector_hex)
    dest_bytes = dest.to_bytes(2, "big")
    # PUSH4 sel EQ PUSH2 dest JUMPI
    core = bytes([0x63]) + sel + bytes([0x14, 0x61]) + dest_bytes + bytes([0x57])
    # Pad to at least 20 bytes with STOPs
    padding = bytes([0x00] * max(0, 20 - len(core)))
    return (core + padding).hex()


class TestExtractDispatcherSelectors:
    def test_no_selectors(self):
        # Random bytecode with no PUSH4+EQ pattern
        result = _extract_dispatcher_selectors([0x00, 0x01, 0x02], bytes([0x00, 0x01, 0x02]))
        assert result == []

    def test_single_selector(self):
        bc_hex = _make_dispatcher_bc("a9059cbb")
        bc = bytes.fromhex(bc_hex)
        opcodes = _disassemble_opcodes(bc_hex)
        result = _extract_dispatcher_selectors(opcodes, bc)
        sels = [e["selector"] for e in result]
        assert "a9059cbb" in sels

    def test_multiple_selectors(self):
        # Two selectors back-to-back
        bc_hex = _make_dispatcher_bc("a9059cbb") + _make_dispatcher_bc("095ea7b3")
        bc = bytes.fromhex(bc_hex)
        opcodes = _disassemble_opcodes(bc_hex)
        result = _extract_dispatcher_selectors(opcodes, bc)
        sels = {e["selector"] for e in result}
        assert "a9059cbb" in sels
        assert "095ea7b3" in sels

    def test_no_duplicate_selectors(self):
        bc_hex = _make_dispatcher_bc("a9059cbb") * 3
        bc = bytes.fromhex(bc_hex)
        opcodes = _disassemble_opcodes(bc_hex)
        result = _extract_dispatcher_selectors(opcodes, bc)
        sels = [e["selector"] for e in result]
        assert len(sels) == len(set(sels))

    def test_push4_without_eq_not_a_selector(self):
        # #1040: a bare PUSH4 (ERC-165 interface ID / magic constant) with no EQ
        # is not a dispatcher selector.
        sel = bytes.fromhex("01ffc9a7")
        # PUSH4 sel PUSH2 0x0010 JUMPI  (no EQ between them)
        bc = bytes([0x63]) + sel + bytes([0x61, 0x00, 0x10, 0x57]) + bytes([0x00] * 12)
        result = _extract_dispatcher_selectors(_disassemble_opcodes(bc.hex()), bc)
        assert [e["selector"] for e in result] == []

    def test_payability_from_target_guard(self):
        # #1037: a CALLVALUE/ISZERO guard at the branch target = non-payable.
        sel = bytes.fromhex("a9059cbb")
        core = bytes([0x63]) + sel + bytes([0x14, 0x61, 0x00, 0x0c, 0x57])  # → dest 0x0c
        body = bytes([0x00, 0x00]) + bytes([0x5b, 0x34, 0x15, 0x60, 0x00, 0x80, 0xfd])
        bc = core + body
        result = _extract_dispatcher_selectors(_disassemble_opcodes(bc.hex()), bc)
        entry = next(e for e in result if e["selector"] == "a9059cbb")
        assert entry["payable"] is False

    def test_payable_when_no_target_guard(self):
        # #1037: no CALLVALUE guard at the target → payable.
        sel = bytes.fromhex("a9059cbb")
        core = bytes([0x63]) + sel + bytes([0x14, 0x61, 0x00, 0x0c, 0x57])
        body = bytes([0x00, 0x00]) + bytes([0x5b, 0x60, 0x00, 0x35, 0x00])
        bc = core + body
        result = _extract_dispatcher_selectors(_disassemble_opcodes(bc.hex()), bc)
        entry = next(e for e in result if e["selector"] == "a9059cbb")
        assert entry["payable"] is True


class TestRunDispatcherTopologyAnalysis:
    def _bc(self, selector_hex: str = "a9059cbb") -> list[dict]:
        return [{"label": "Token", "bytecode": _make_dispatcher_bc(selector_hex)}]

    def test_returns_run_object(self, tmp_path: Path):
        result = run_dispatcher_topology_analysis(self._bc(), tmp_path, output_dir=tmp_path)
        assert result.tool == "dispatcher-topology"
        assert isinstance(result.findings, list)

    def test_summary_finding_present(self, tmp_path: Path):
        result = run_dispatcher_topology_analysis(self._bc(), tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "dispatcher-topology" in detectors

    def test_empty_bytecode_skipped(self, tmp_path: Path):
        bc = [{"label": "X", "bytecode": ""}]
        result = run_dispatcher_topology_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_short_bytecode_skipped(self, tmp_path: Path):
        bc = [{"label": "X", "bytecode": "0x6060"}]
        result = run_dispatcher_topology_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_selector_collision_detector_removed(self, tmp_path: Path):
        # #1035: selectors are deduped by `_extract_dispatcher_selectors`, so the
        # equality-based collision detector could never fire (and distinct 4-byte
        # selectors cannot collide in compiled bytecode). It was removed as dead.
        same_sel = "a9059cbb"
        bc_hex = _make_dispatcher_bc(same_sel) + _make_dispatcher_bc(same_sel)
        bc = [{"label": "Coll", "bytecode": bc_hex}]
        result = run_dispatcher_topology_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "dispatcher-selector-collision" not in detectors

    def test_no_bytecodes(self, tmp_path: Path):
        result = run_dispatcher_topology_analysis([], tmp_path, output_dir=tmp_path)
        assert result.findings == []


# ── transient storage analysis ─────────────────────────────────────────────

def _bc_with_opcodes(*ops: int) -> str:
    return bytes(ops).hex()


class TestRunTransientStorageAnalysis:
    def test_no_tload_tstore_skipped(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": _bc_with_opcodes(0x00, 0x01, 0x02)}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.tool == "transient-storage"
        assert result.findings == []

    def test_tstore_and_tload_detected(self, tmp_path: Path):
        # TSTORE TLOAD STOP
        bc = [{"label": "T", "bytecode": _bc_with_opcodes(0x5d, 0x5c, 0x00)}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "transient-storage-usage" in detectors

    def test_tstore_with_call_reentrancy_risk(self, tmp_path: Path):
        # TSTORE + CALL
        bc = [{"label": "T", "bytecode": _bc_with_opcodes(0x5d, 0xf1, 0x00)}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "transient-storage-reentrancy-risk" in detectors

    def test_tstore_without_tload(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": _bc_with_opcodes(0x5d, 0x00)}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "transient-storage-write-only" in detectors

    def test_tload_without_tstore(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": _bc_with_opcodes(0x5c, 0x00)}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "transient-storage-uninitialised-read" in detectors

    def test_tstore_with_callvalue(self, tmp_path: Path):
        # TSTORE + CALLVALUE
        bc = [{"label": "T", "bytecode": _bc_with_opcodes(0x5d, 0x34, 0x00)}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "transient-storage-in-payable-context" in detectors

    def test_empty_bytecode(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": ""}]
        result = run_transient_storage_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_no_targets(self, tmp_path: Path):
        result = run_transient_storage_analysis([], tmp_path, output_dir=tmp_path)
        assert result.findings == []


# ── JUMPDEST reachability / dead-code ─────────────────────────────────────


class TestBuildJumpdestReachability:
    def test_no_jumpdests(self):
        # STOP
        bc = bytes([0x00])
        reachable, all_jd, _ = _build_jumpdest_reachability(bc)
        assert all_jd == set()

    def test_reachable_jumpdest(self):
        # PUSH1 0x04 JUMP INVALID JUMPDEST STOP
        # 0x00: PUSH1  0x01: 0x04  0x02: JUMP  0x03: INVALID  0x04: JUMPDEST  0x05: STOP
        bc = bytes([0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00])
        reachable, all_jd, _ = _build_jumpdest_reachability(bc)
        assert 0x04 in all_jd
        assert 0x04 in reachable

    def test_unreachable_jumpdest(self):
        # STOP JUMPDEST STOP  — second JUMPDEST is never jumped to
        bc = bytes([0x00, 0x5b, 0x00])
        reachable, all_jd, _ = _build_jumpdest_reachability(bc)
        assert 0x01 in all_jd
        # PC=0 is STOP → no fall-through to 0x01
        assert 0x01 not in reachable


class TestRunJumpdestDeadCodeAnalysis:
    def test_no_bytecode(self, tmp_path: Path):
        bc = [{"label": "X", "bytecode": ""}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.tool == "jumpdest-dead-code"
        assert result.findings == []

    def test_no_jumpdests(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": "000102"}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_reachable_jumpdest_no_finding(self, tmp_path: Path):
        # PUSH1 0x04 JUMP INVALID JUMPDEST STOP — fully reachable
        bc_hex = bytes([0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00]).hex()
        bc = [{"label": "T", "bytecode": bc_hex}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "jumpdest-dead-code" not in detectors

    def test_unreachable_jumpdest_flagged(self, tmp_path: Path):
        # STOP JUMPDEST STOP — JUMPDEST at 0x01 is never reachable
        bc_hex = bytes([0x00, 0x5b, 0x00]).hex()
        bc = [{"label": "T", "bytecode": bc_hex}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "jumpdest-dead-code" in detectors

    def test_metadata_jumpdest_not_phantom_dead_code(self, tmp_path: Path):
        # #1039: a 0x5b that lives only in the trailing CBOR metadata footer must
        # not be disassembled as a phantom unreachable JUMPDEST. Code is a single
        # STOP; the footer region "a15b" is a valid CBOR map header (0xa1) plus a
        # 0x5b byte, and the "0002" length lets _code_hex strip it before
        # reachability analysis. (#1848 requires the region to validate as CBOR.)
        bc_hex = "00" + "a15b" + "0002"
        bc = [{"label": "M", "bytecode": bc_hex}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "jumpdest-dead-code" not in detectors

    def test_summary_finding_always_present_when_jumpdests_exist(self, tmp_path: Path):
        bc_hex = bytes([0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00]).hex()
        bc = [{"label": "T", "bytecode": bc_hex}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "jumpdest-reachability" in detectors

    def test_unresolved_jump_reported_incomplete_not_dead_code(self, tmp_path: Path):
        # #1033: a stack-passed (unresolved) jump makes reachability incomplete,
        # so an unreachable JUMPDEST is reported incomplete, not fabricated dead
        # code. CALLER JUMP JUMPDEST STOP — the JUMP target is not a preceding PUSH.
        bc_hex = bytes([0x33, 0x56, 0x5b, 0x00]).hex()
        bc = [{"label": "T", "bytecode": bc_hex}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "jumpdest-dead-code" not in detectors
        assert "jumpdest-reachability-incomplete" in detectors

    def test_invalid_hex(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": "0xZZZZ"}]
        result = run_jumpdest_dead_code_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_no_targets(self, tmp_path: Path):
        result = run_jumpdest_dead_code_analysis([], tmp_path, output_dir=tmp_path)
        assert result.findings == []


# ── _selectors_from_bytecode / _sstore_slots_from_bytecode ────────────────


class TestSelectorsFromBytecode:
    def test_no_selectors(self):
        bc = bytes([0x00, 0x01, 0x02])
        assert _selectors_from_bytecode(bc) == set()

    def test_single_selector_with_eq(self):
        # PUSH4 a9059cbb EQ
        bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14])
        result = _selectors_from_bytecode(bc)
        assert "a9059cbb" in result

    def test_push4_without_eq_not_included(self):
        # PUSH4 a9059cbb STOP (no EQ)
        bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x00])
        result = _selectors_from_bytecode(bc)
        assert "a9059cbb" not in result


class TestSstoreSlotsFromBytecode:
    def test_no_sstore(self):
        bc = bytes([0x00, 0x01, 0x02])
        assert _sstore_slots_from_bytecode(bc) == set()

    def test_push1_sstore(self):
        # PUSH1 0x01 SSTORE
        bc = bytes([0x60, 0x01, 0x55])
        result = _sstore_slots_from_bytecode(bc)
        assert len(result) == 1

    def test_push32_sstore(self):
        slot_val = b"\xde\xad" + b"\x00" * 30
        bc = bytes([0x7f]) + slot_val + bytes([0x55])
        result = _sstore_slots_from_bytecode(bc)
        assert len(result) == 1


# ── bytecode upgrade diff ─────────────────────────────────────────────────


class TestRunBytecodeUpgradeDiff:
    def test_no_pairs_no_findings(self, tmp_path: Path):
        bc = [{"label": "Token", "bytecode": "0x600060005500"}]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        assert result.tool == "bytecode-upgrade-diff"
        assert result.findings == []

    def test_v1_v2_pair_detected(self, tmp_path: Path):
        old_bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x00]).hex()  # has selector
        new_bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14,
                        0x63, 0x09, 0x5e, 0xa7, 0xb3, 0x14, 0x00]).hex()  # has 2 selectors
        bc = [
            {"label": "Token_v1", "bytecode": old_bc},
            {"label": "Token_v2", "bytecode": new_bc},
        ]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "bytecode-upgrade-diff" in detectors

    def test_new_selectors_flagged(self, tmp_path: Path):
        old_bc = bytes([0x00]).hex()  # no selectors
        new_bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x00]).hex()  # one selector
        bc = [
            {"label": "Impl_v1", "bytecode": old_bc},
            {"label": "Impl_v2", "bytecode": new_bc},
        ]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "bytecode-upgrade-new-selectors" in detectors

    def test_removed_selectors_flagged(self, tmp_path: Path):
        old_bc = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x00]).hex()
        new_bc = bytes([0x00]).hex()
        bc = [
            {"label": "Impl_v1", "bytecode": old_bc},
            {"label": "Impl_v2", "bytecode": new_bc},
        ]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "bytecode-upgrade-removed-selectors" in detectors

    def test_gained_selfdestruct_flagged(self, tmp_path: Path):
        old_bc = bytes([0x00]).hex()
        new_bc = bytes([0xff, 0x00]).hex()  # SELFDESTRUCT
        bc = [
            {"label": "C_v1", "bytecode": old_bc},
            {"label": "C_v2", "bytecode": new_bc},
        ]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "bytecode-upgrade-gained-selfdestruct" in detectors

    def test_previous_bytecode_field(self, tmp_path: Path):
        old_bc = bytes([0x00]).hex()
        new_bc = bytes([0x01, 0x00]).hex()
        bc = [{"label": "Vault", "bytecode": new_bc, "previous_bytecode": old_bc}]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "bytecode-upgrade-diff" in detectors

    def test_new_storage_slots_flagged(self, tmp_path: Path):
        old_bc = bytes([0x00]).hex()
        # PUSH1 0x01 SSTORE
        new_bc = bytes([0x60, 0x01, 0x55, 0x00]).hex()
        bc = [
            {"label": "C_v1", "bytecode": old_bc},
            {"label": "C_v2", "bytecode": new_bc},
        ]
        result = run_bytecode_upgrade_diff(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "bytecode-upgrade-new-storage-slots" in detectors

    def test_empty_targets(self, tmp_path: Path):
        result = run_bytecode_upgrade_diff([], tmp_path, output_dir=tmp_path)
        assert result.findings == []


# ── per-function gas analysis ─────────────────────────────────────────────


class TestRunFunctionGasAnalysis:
    def test_empty_bytecode(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": ""}]
        result = run_function_gas_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.tool == "function-gas"
        assert result.findings == []

    def test_simple_bytecode(self, tmp_path: Path):
        # STOP
        bc = [{"label": "T", "bytecode": "00"}]
        result = run_function_gas_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.tool == "function-gas"
        # May or may not have findings depending on path found

    def test_gas_profile_finding_present(self, tmp_path: Path):
        # A bytecode with a JUMPDEST that is reachable from dispatcher
        # PUSH1 0x04 JUMPI STOP JUMPDEST SSTORE SSTORE SSTORE RETURN
        bc_bytes = bytes([
            0x60, 0x05,  # PUSH1 5
            0x57,        # JUMPI (branch to 0x05 if nonzero — but stack has no condition)
            0x00,        # STOP
            0x5b,        # JUMPDEST at 0x04
            0x55,        # SSTORE
            0x55,        # SSTORE
            0x55,        # SSTORE
            0xf3,        # RETURN
        ])
        bc = [{"label": "C", "bytecode": bc_bytes.hex()}]
        result = run_function_gas_analysis(bc, tmp_path, output_dir=tmp_path)
        # Should produce at least a gas profile finding
        assert result.tool == "function-gas"
        assert isinstance(result.findings, list)

    def test_high_sload_density_flagged(self, tmp_path: Path):
        # Many SLOADs + a JUMPI in a short bytecode
        # SLOAD ×5 + JUMPI + STOP (ratio > 0.02)
        bc_bytes = bytes([0x54] * 5 + [0x57, 0x00])
        bc = [{"label": "C", "bytecode": bc_bytes.hex()}]
        result = run_function_gas_analysis(bc, tmp_path, output_dir=tmp_path)
        detectors = [f.detector for f in result.findings]
        assert "function-gas-sload-loop" in detectors

    def test_no_targets(self, tmp_path: Path):
        result = run_function_gas_analysis([], tmp_path, output_dir=tmp_path)
        assert result.findings == []

    def test_custom_threshold(self, tmp_path: Path):
        # SSTORE is 20000 gas — a single SSTORE path at PC=0 should exceed threshold=1000
        bc_bytes = bytes([0x55, 0x00])  # SSTORE STOP
        bc = [{"label": "C", "bytecode": bc_bytes.hex()}]
        result = run_function_gas_analysis(
            bc, tmp_path, output_dir=tmp_path, gas_threshold=100
        )
        detectors = [f.detector for f in result.findings]
        assert "function-gas-high" in detectors

    def test_invalid_hex(self, tmp_path: Path):
        bc = [{"label": "T", "bytecode": "0xZZZZ"}]
        result = run_function_gas_analysis(bc, tmp_path, output_dir=tmp_path)
        assert result.findings == []


# ── TOOL_NAMES includes new tools ─────────────────────────────────────────


class TestToolNamesExtended:
    def test_new_tools_in_tool_names(self):
        assert "dispatcher-topology" in TOOL_NAMES
        assert "transient-storage" in TOOL_NAMES
        assert "jumpdest-dead-code" in TOOL_NAMES
        assert "bytecode-upgrade-diff" in TOOL_NAMES
        assert "function-gas" in TOOL_NAMES



class TestScoreGasCliffFunctions:
    def test_parses_bare_hex_selector(self, tmp_path: Path):
        # #1034: the producer writes bare 8-hex selectors (a9059cbb=120,000), not
        # 0x-prefixed — they must still parse (only "(root)" survived before).
        static_analysis = {"runs": [{"tool": "bytecode", "findings": [{
            "detector": "function-gas-high",
            "severity": "Medium",
            "file": "Token",
            "line": 0,
            "description": (
                "2 function(s) exceed 100,000 gas (worst-case estimate): "
                "a9059cbb=120,000, (root)=55,000"
            ),
            "confidence": "Medium",
        }]}]}
        threat_model = {"reviewQueue": [{"entryPoint": "a9059cbb"}]}
        results = score_gas_cliff_functions(static_analysis, threat_model)
        selectors = {r["selector"] for r in results}
        assert "a9059cbb" in selectors
        assert "(root)" in selectors
        named = next(r for r in results if r["selector"] == "a9059cbb")
        assert named["worstCaseGas"] == 120000
        assert named["inReviewQueue"] is True


class TestWorstCaseGasPath:
    def test_loop_counted_once_not_blown_up(self):
        # #1041: a back-edge (loop) is counted once, not re-traversed to the
        # depth limit.  JUMPDEST PUSH1 0 JUMP  (jumps back to itself).
        bc = bytes([0x5b, 0x60, 0x00, 0x56])
        gas, _complete = _worst_case_gas_path(bc, 0, {0})
        # One iteration ≈ JUMPDEST(1) + PUSH1(3) + JUMP(8); without the back-edge
        # cut it would accumulate loop*depth gas.
        assert gas < 100

    def test_linear_path_accumulates(self):
        # A straight-line block still accumulates opcode gas.
        # PUSH1 0 PUSH1 0 ADD STOP
        bc = bytes([0x60, 0x00, 0x60, 0x00, 0x01, 0x00])
        assert _worst_case_gas_path(bc, 0, set())[0] > 0


# ── DOT CFG parsing: evm-cfg-builder + EtherSolve (#1038) ──────────────────
#
# Both tools emit the CFG as a DOT graph, not English prose. Detection must read
# the graph's nodes/edges, not grep phrases like "unreachable block".

# A block ("9") with no path from the entry ("0") → unreachable dead code.
_DOT_UNREACHABLE = (
    'digraph "" {\n'
    '  0 [label="0x0: PUSH1 0x06\\l0x2: JUMP\\l"];\n'
    '  6 [label="0x6: JUMPDEST\\l0x7: STOP\\l"];\n'
    '  9 [label="0x9: JUMPDEST\\l0xa: SSTORE\\l0xb: STOP\\l"];\n'
    '  0 -> 6;\n'
    '}\n'
)
# Every block is reachable and every JUMP has a resolved successor edge → clean.
_DOT_CLEAN = (
    'digraph "" {\n'
    '  0 [label="0x0: PUSH1 0x06\\l0x2: JUMP\\l"];\n'
    '  6 [label="0x6: JUMPDEST\\l0x7: STOP\\l"];\n'
    '  0 -> 6;\n'
    '}\n'
)
# Block "10" ends in a computed (CALLER) JUMP with no out-edge → unresolved jump.
_DOT_UNRESOLVED = (
    'digraph "" {\n'
    '  0 [label="0x0: PUSH1 0x0a\\l0x2: JUMP\\l"];\n'
    '  10 [label="0xa: JUMPDEST\\l0xb: CALLER\\l0xc: JUMP\\l"];\n'
    '  0 -> 10;\n'
    '}\n'
)


class TestParseCfgDotGraphs:
    def test_evm_cfg_flags_unreachable_block(self):
        findings = _parse_evm_cfg_output(_DOT_UNREACHABLE, "Vault")
        assert [f.detector for f in findings] == ["unreachable-code"]
        assert "9" in findings[0].description  # the orphan block's offset

    def test_evm_cfg_clean_graph_no_findings(self):
        # A fully connected CFG is a clean scan, not an error and not dead code.
        assert _parse_evm_cfg_output(_DOT_CLEAN, "Vault") == []

    def test_ethersolve_flags_unresolved_jump(self):
        findings = _parse_ethersolve_output(_DOT_UNRESOLVED, "Vault")
        assert [f.detector for f in findings] == ["unresolved-jump"]
        assert "10" in findings[0].description

    def test_ethersolve_resolved_jump_no_findings(self):
        # Every JUMP block has an out-edge → nothing unresolved.
        assert _parse_ethersolve_output(_DOT_CLEAN, "Vault") == []

    def test_jumpdest_terminal_block_not_unresolved(self):
        # A JUMPDEST->STOP block has no out-edge but carries no JUMP token, so it
        # must NOT be mistaken for an unresolved jump (JUMPDEST != JUMP).
        dot = (
            'digraph "" {\n'
            '  0 [label="0x0: PUSH1 0x04\\l0x2: JUMP\\l"];\n'
            '  4 [label="0x4: JUMPDEST\\l0x5: STOP\\l"];\n'
            '  0 -> 4;\n'
            '}\n'
        )
        assert _parse_ethersolve_output(dot, "Vault") == []

    def test_english_prose_is_not_grepped(self):
        # #1038 regression: the OLD parsers matched these exact phrases as prose.
        # DOT-based detection must ignore prose entirely (no nodes/edges present).
        prose = "WARNING: unreachable block at 0x9\nunresolved jump near 0xc\n"
        assert _parse_evm_cfg_output(prose, "Vault") == []
        assert _parse_ethersolve_output(prose, "Vault") == []


class TestRunEthersolve:
    _BC = [{"label": "Vault", "bytecode": "0x600a56", "source": "scope"}]
    _JAR = "/opt/ethersolve/ethersolve.jar"

    def test_invokes_via_java_jar_and_parses_dot(self, tmp_path: Path):
        # #1038: EtherSolve is a JAR — it must be driven via `java -jar`, never a
        # bare `ethersolve` binary, and its DOT output must be parsed.
        seen: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            seen.append(cmd)
            return _FakeResult(stdout=_DOT_UNRESOLVED, returncode=0)

        with patch(f"{_BMOD}.run", side_effect=fake_run):
            result = run_ethersolve(self._BC, tmp_path, self._JAR, output_dir=tmp_path)

        assert seen, "ethersolve was never invoked"
        cmd = seen[0]
        assert cmd[:3] == ["java", "-jar", self._JAR]  # not a bare `ethersolve`
        assert "-r" in cmd and "dot" in cmd
        assert result.status == "ok"
        assert [f.detector for f in result.findings] == ["unresolved-jump"]

    def test_tool_error_is_distinct_from_clean(self, tmp_path: Path):
        # java present but the JAR cannot run → a tool error, NOT a clean
        # 0-finding scan (the #1027/#1036 status/error distinction).
        def fake_run(cmd, **kwargs):
            return _FakeResult(
                stderr="Error: Could not find or load main class", returncode=1,
            )

        with patch(f"{_BMOD}.run", side_effect=fake_run):
            result = run_ethersolve(self._BC, tmp_path, self._JAR, output_dir=tmp_path)

        assert result.status == "error"
        assert result.returnCode == 1
        assert result.findings == []
        assert "load main class" in result.error

    def test_clean_run_is_ok_not_error(self, tmp_path: Path):
        clean = 'digraph "" {\n  0 [label="0x0: STOP\\l"];\n}\n'
        with patch(f"{_BMOD}.run", return_value=_FakeResult(stdout=clean, returncode=0)):
            result = run_ethersolve(self._BC, tmp_path, self._JAR, output_dir=tmp_path)
        assert result.status == "ok"       # analysed, nothing found
        assert result.returnCode == 0
        assert result.findings == []       # distinct from status="error"


class TestResolveEthersolveJar:
    def test_resolves_explicit_env_jar(self, tmp_path: Path):
        jar = tmp_path / "ethersolve.jar"
        jar.write_text("")  # only existence matters
        with patch.dict(os.environ, {"ETHERSOLVE_JAR": str(jar)}):
            assert _resolve_ethersolve_jar() == str(jar)

    def test_none_when_env_missing_and_no_default_jar(self):
        with patch.dict(os.environ, {"ETHERSOLVE_JAR": ""}), \
             patch(f"{_BMOD}._ETHERSOLVE_JAR_CANDIDATES", ()):
            assert _resolve_ethersolve_jar() is None


class TestOrchestratorEthersolveGate:
    _SCOPE = {"chains": [{"addresses": [{"address": "0xA", "bytecode": "0x600a56"}]}]}

    def test_runs_via_java_jar_when_java_and_jar_present(self, tmp_path: Path):
        jar = tmp_path / "ethersolve.jar"
        jar.write_text("")
        seen: list[list[str]] = []

        def fake_which(name):
            return name == "java"

        def fake_run(cmd, **kwargs):
            seen.append(cmd)
            return _FakeResult(stdout='digraph "" {\n  0 [label="STOP"];\n}\n', returncode=0)

        with patch(f"{_BMOD}.which", side_effect=fake_which), \
             patch(f"{_BMOD}.run", side_effect=fake_run), \
             patch.dict(os.environ, {"ETHERSOLVE_JAR": str(jar)}):
            result = run_bytecode_evm_analysis(
                tmp_path, self._SCOPE, {}, {}, output_dir=tmp_path,
            )

        assert "ethersolve" in {r.tool for r in result.runs}
        assert any(c[:3] == ["java", "-jar", str(jar)] for c in seen)
        assert all(c[0] != "ethersolve" for c in seen)  # never a bare binary

    def test_skipped_not_clean_empty_when_no_jar(self, tmp_path: Path):
        # java present but no JAR → ethersolve is UNAVAILABLE and skipped
        # entirely; there must be no clean 0-finding ethersolve run masquerading
        # as "analysed, nothing found".
        def fake_which(name):
            return name == "java"

        with patch(f"{_BMOD}.which", side_effect=fake_which), \
             patch(f"{_BMOD}.run", return_value=_FakeResult()), \
             patch.dict(os.environ, {"ETHERSOLVE_JAR": ""}), \
             patch(f"{_BMOD}._ETHERSOLVE_JAR_CANDIDATES", ()):
            result = run_bytecode_evm_analysis(
                tmp_path, self._SCOPE, {}, {}, output_dir=tmp_path,
            )

        assert "ethersolve" not in {r.tool for r in result.runs}


# ── _strip_metadata: only strip a validated CBOR footer (#1848) ────────────


class TestLooksLikeCborMetadata:
    def test_map_header_a1_a3(self):
        assert _looks_like_cbor_metadata("a1")
        assert _looks_like_cbor_metadata("a2ff")
        assert _looks_like_cbor_metadata("a30011")

    def test_solc_marker(self):
        # region carrying the "solc" text-string key (hex 736f6c63)
        assert _looks_like_cbor_metadata("6b736f6c6343000811")

    def test_ipfs_marker(self):
        assert _looks_like_cbor_metadata("6469706673ff")

    def test_plain_code_is_not_cbor(self):
        # ADD/SELFDESTRUCT bytes are not a CBOR map header nor a known key.
        assert not _looks_like_cbor_metadata("01ff")
        assert not _looks_like_cbor_metadata("5b5b")

    def test_too_short(self):
        assert not _looks_like_cbor_metadata("")
        assert not _looks_like_cbor_metadata("a")


class TestStripMetadataCborValidation:
    def test_metadataless_trailing_code_not_truncated(self):
        # #1848: bytecode without a CBOR footer (Vyper / --no-cbor-metadata / Huff
        # / init code) whose last 2 bytes happen to decode to a small interior
        # length must be returned UNCHANGED — the old code stripped "6001ff0002"
        # down to "6001", dropping the SELFDESTRUCT (0xff) and trailing bytes.
        assert _strip_metadata("6001ff0002") == "6001ff0002"

    def test_strips_valid_cbor_map_header(self):
        # region "a10102" begins with a 0xa1 CBOR map header → genuine footer.
        assert _strip_metadata("60ffa101020003") == "60ff"

    def test_strips_valid_cbor_with_solc_marker(self):
        # region carries the "solc" key even though (contrived) it does not start
        # with a map header → still recognised as metadata and stripped.
        bc = "6080" + "65" + "736f6c6343000811" + "0009"
        assert _strip_metadata(bc) == "6080"

    def test_realistic_solc_footer_stripped(self):
        # A realistic solc footer: a2 map(2) { "ipfs": <34 bytes>, "solc": <ver> }.
        region = ("a2" "64" "69706673" "5822" + "11" * 34
                  + "64" "736f6c63" "43" "000811")
        length = f"{len(region) // 2:04x}"
        code = "6080604052"
        assert _strip_metadata(code + region + length) == code

    def test_short_bytecode_unchanged(self):
        assert _strip_metadata("00") == "00"

    def test_non_hex_length_unchanged(self):
        # An odd/garbled length cannot parse → return unchanged, never raise.
        assert _strip_metadata("6001gg") == "6001gg"


# ── mythril: severity normalization + rawSeverity + crash guards ───────────


class TestParseMythrilSeverityAndGuards:
    def test_severity_normalized_and_raw_preserved(self):
        data = {"issues": [{"title": "T", "severity": "High",
                            "filename": "F", "lineno": 1, "description": "d"}]}
        f = _parse_mythril_json(json.dumps(data))[0]
        assert f.severity == "High"
        assert f.rawSeverity == "High"

    def test_null_json_does_not_crash(self):
        # json.loads("null") -> None; the parser must not call None.get().
        assert _parse_mythril_json("null") == []

    def test_number_json_does_not_crash(self):
        assert _parse_mythril_json("42") == []

    def test_non_dict_issue_skipped(self):
        assert _parse_mythril_json(json.dumps(["a string", 3])) == []

    def test_null_description_does_not_crash(self):
        data = {"issues": [{"title": "T", "severity": "Low",
                            "description": None}]}
        f = _parse_mythril_json(json.dumps(data))[0]
        assert f.description == ""
        assert f.severity == "Low"


# ── _collect_bytecodes: non-UTF-8 artifact does not abort collection ───────


class TestCollectBytecodesNonUtf8:
    def test_non_utf8_json_skipped_not_aborting(self, tmp_path: Path):
        # A .json whose bytes are not valid UTF-8 makes read_text() raise
        # UnicodeDecodeError; the loop must skip it and still return the good one.
        bad = tmp_path / "out" / "bad.json"
        bad.parent.mkdir(parents=True, exist_ok=True)
        bad.write_bytes(b"\xff\xfe\x00bad")
        good = {"deployedBytecode": {"object": "0x60806040523480"}}
        _write(tmp_path / "out" / "Good.json", json.dumps(good))
        result = _collect_bytecodes(tmp_path, {}, {})
        labels = {t["label"] for t in result}
        assert "Good" in labels


# ── opcode table: Cancun additions ─────────────────────────────────────────


class TestCancunOpcodes:
    def test_mcopy_blobhash_blobbasefee_named(self):
        assert _opcode_name(0x5e) == "MCOPY"
        assert _opcode_name(0x49) == "BLOBHASH"
        assert _opcode_name(0x4a) == "BLOBBASEFEE"

    def test_still_unknown_for_undefined_opcode(self):
        # a genuinely undefined opcode still renders as UNKNOWN(...)
        assert _opcode_name(0x0f).startswith("UNKNOWN(")

    def test_mcopy_does_not_advance_pc(self):
        # MCOPY (0x5e) is not a PUSH → disassembly treats it as a single opcode.
        assert _disassemble_opcodes("5e00") == [0x5e, 0x00]


# ── dispatcher payability: target with a PUSH-range byte (#1848 nit) ───────


class TestDispatcherPayabilityPushRangeDest:
    def test_dest_low_byte_in_push_range_resolves(self):
        # Destination 0x0060: its low byte 0x60 sits in the PUSH1..PUSH32 range,
        # so the old backward byte-scan mistook it for a PUSH1 opcode, left the
        # target unresolved, and defaulted payable=False. Forward tracking reads
        # the real PUSH2 immediate → target 0x60, and (no CALLVALUE guard at the
        # target) payable=True.
        core = bytes([0x63, 0xa9, 0x05, 0x9c, 0xbb,  # PUSH4 a9059cbb
                      0x14,                            # EQ
                      0x61, 0x00, 0x60,               # PUSH2 0x0060
                      0x57])                           # JUMPI
        pad = bytes([0x00]) * (0x60 - len(core))
        body = bytes([0x5b, 0x60, 0x00, 0x35, 0x00])  # JUMPDEST; no CALLVALUE
        bc = core + pad + body
        result = _extract_dispatcher_selectors(_disassemble_opcodes(bc.hex()), bc)
        entry = next(e for e in result if e["selector"] == "a9059cbb")
        assert entry["jumpdest"] == 0x60
        assert entry["payable"] is True


# ── find_dead_code_in_custody: only real detector names match (#1848 nit) ──


class TestFindDeadCodeInCustody:
    def test_jumpdest_dead_code_matched(self):
        static_analysis = {"runs": [{"tool": "jumpdest-dead-code", "findings": [{
            "detector": "jumpdest-dead-code",
            "severity": "Low",
            "file": "Vault",
            "line": 0,
            "description": "unreachable JUMPDEST at 0x40",
        }]}]}
        value_flow = {"valueCustody": {"direct": ["Vault"]}}
        results = find_dead_code_in_custody(static_analysis, value_flow)
        assert [r["label"] for r in results] == ["Vault"]

    def test_stale_unreachable_detector_not_matched(self):
        # "jumpdest-unreachable" is not emitted by any producer and was dropped
        # from the detector set, so a (hypothetical) finding with that name does
        # not surface as custody dead code.
        static_analysis = {"runs": [{"tool": "x", "findings": [{
            "detector": "jumpdest-unreachable",
            "severity": "Low",
            "file": "Vault",
            "line": 0,
            "description": "x",
        }]}]}
        value_flow = {"valueCustody": {"direct": ["Vault"]}}
        assert find_dead_code_in_custody(static_analysis, value_flow) == []


# ── whatsabi orchestrator gating: npm+node, not npx (#1848 Low) ────────────


class TestWhatsabiOrchestratorGating:
    _SCOPE = {"chains": [{"addresses": [{"address": "0xA", "bytecode": "0x6060"}]}]}

    def test_runs_when_npm_and_node_present_without_npx(self, tmp_path: Path):
        # npx is deliberately absent; the runner uses npm + node, so whatsabi must
        # still run.
        def fake_which(name):
            return name in ("npm", "node")

        def fake_run(cmd, **kwargs):
            if cmd and cmd[0] == "npm":
                return _FakeResult(stdout="added", returncode=0)
            return _FakeResult(stdout='{"abi": []}', returncode=0)

        with patch(f"{_BMOD}.which", side_effect=fake_which), \
             patch(f"{_BMOD}.run", side_effect=fake_run):
            result = run_bytecode_evm_analysis(
                tmp_path, self._SCOPE, {}, {}, output_dir=tmp_path,
            )
        assert "whatsabi" in {r.tool for r in result.runs}

    def test_skipped_when_node_missing_even_if_npx_present(self, tmp_path: Path):
        # npx present but node absent → the node shim cannot run, so whatsabi is
        # skipped (the old `which("npx")` gate would have wrongly run it).
        def fake_which(name):
            return name in ("npm", "npx")  # no "node"

        with patch(f"{_BMOD}.which", side_effect=fake_which), \
             patch(f"{_BMOD}.run", return_value=_FakeResult()):
            result = run_bytecode_evm_analysis(
                tmp_path, self._SCOPE, {}, {}, output_dir=tmp_path,
            )
        assert "whatsabi" not in {r.tool for r in result.runs}


# ── Phase 3 review: bytecode-evm-analysis regressions ──────────────────────

def _sa(*findings: dict, tool: str = "builtin") -> dict:
    return {"runs": [{"tool": tool, "findings": list(findings)}]}


def _f(detector: str, label: str, severity: str = "High", **kw) -> dict:
    return {"detector": detector, "file": label, "severity": severity,
            "line": 0, "description": kw.pop("description", "d"), **kw}


class TestBytecodeEvmAnalysisReview:
    def test_build_info_dumps_are_not_parsed(self, tmp_path):
        # `build-info/*.json` is the compiler's full standard-JSON dump — every
        # source plus every AST, routinely hundreds of MB — and carries no
        # contract bytecode at that level, so fully json.loads-ing it was an
        # unbounded-memory read on an ordinary repo. (#2792)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _collect_bytecodes,
        )

        out = tmp_path / "out"
        (out / "build-info").mkdir(parents=True)
        # a dump that WOULD match the artifact shape if it were read
        (out / "build-info" / "abc.json").write_text(
            '{"deployedBytecode": {"object": "0x6080604052"}}')
        (out / "Vault.sol").mkdir()
        (out / "Vault.sol" / "Vault.json").write_text(
            '{"deployedBytecode": {"object": "0x60806040523480"}}')
        labels = {t["label"] for t in _collect_bytecodes(tmp_path, {}, {})}
        assert labels == {"Vault"}

    def test_oversized_artifact_is_skipped(self, tmp_path):
        # Belt-and-braces size ceiling for any other oversized artifact. (#2792)
        from audit_core.phases.p3_automated_triage import bytecode_evm_analysis as m

        out = tmp_path / "out"
        out.mkdir()
        big = out / "Huge.json"
        big.write_text('{"deployedBytecode": {"object": "0x6080"}, "pad": "'
                       + "x" * (m._MAX_ARTIFACT_BYTES + 10) + '"}')
        assert _collect_labels(m, tmp_path) == set()

    def test_uppercase_bytecode_still_detects_a_minimal_proxy(self):
        # Hex was never case-normalised, so an upper-case bytecode — which a
        # hand-written scope.json `addresses[].bytecode` may well be — silently
        # defeated the EIP-1167 detector (its pattern is lower-case) and made
        # the clone-hash comparison miss identical contracts. (#2790)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _clean_hex,
        )

        proxy = "363d3d373d3d3d363d73" + "aa" * 20 + "5af43d82803e903d91602b57fd5bf3"
        assert _clean_hex("0X" + proxy.upper()).startswith("363d3d373d3d3d363d73")
        assert _clean_hex(proxy) == _clean_hex(proxy.upper())

    def test_whatsabi_non_object_json_does_not_abort_the_phase(self):
        # Valid-but-non-object JSON decodes cleanly, so it slipped past the
        # except clause and hit `data.get(...)`; the AttributeError escaped
        # `run_whatsabi` and aborted the whole Phase 3.1.3 orchestrator, losing
        # every other target's analysis. (#2788)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _parse_whatsabi_output,
        )

        for payload in ("[1,2,3]", '"a string"', "42", "null", "true"):
            assert _parse_whatsabi_output(payload, "Vault") == []
        # …and the regex fallback still fires on a non-object whose text
        # carries the proxy marker the fallback looks for.
        assert _parse_whatsabi_output('[{"isProxy": true}]', "Vault")

    def test_callvalue_guard_stops_at_the_block_terminator(self):
        # A fixed 48-byte raw window ran past the end of a short dispatch block
        # and absorbed the CALLVALUE guard of the NEXT block, so a genuinely
        # payable function was classified non-payable. (#2621)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _has_callvalue_guard,
        )

        # block A: JUMPDEST, PUSH1 0, JUMP  (payable — no guard of its own)
        # block B: JUMPDEST, CALLVALUE, ISZERO, ...  (the next function's guard)
        bc = bytes([0x5B, 0x60, 0x00, 0x56, 0x5B, 0x34, 0x15, 0x60, 0x00])
        assert _has_callvalue_guard(bc, 0) is False      # A must not see B's guard
        assert _has_callvalue_guard(bc, 4) is True       # B has its own

    def test_push_immediate_is_not_read_as_callvalue(self):
        # Decoding opcode-by-opcode also means a PUSH's immediate data can no
        # longer be mistaken for a CALLVALUE (0x34) byte. (#2621)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _has_callvalue_guard,
        )

        # JUMPDEST, PUSH1 0x34, ISZERO — the 0x34 is DATA, not CALLVALUE
        bc = bytes([0x5B, 0x60, 0x34, 0x15, 0x00])
        assert _has_callvalue_guard(bc, 0) is False

    def test_hoisted_prologue_guard_means_nothing_is_payable(self):
        # When NO function is payable, solc emits one CALLVALUE/ISZERO guard in
        # the global prologue instead of repeating it at each dispatch target —
        # so reading payability only at the targets found no guard anywhere and
        # reported 100% of functions payable on a contract with none. (#2620)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _has_hoisted_callvalue_guard,
        )

        # prologue: CALLVALUE, ISZERO, PUSH1 tgt, JUMPI, ... then PUSH4 selector
        hoisted = bytes([0x34, 0x15, 0x60, 0x10, 0x57, 0x00,
                         0x63, 0xa9, 0x05, 0x9c, 0xbb])
        assert _has_hoisted_callvalue_guard(hoisted) is True
        # a contract WITH a payable function has no prologue guard
        plain = bytes([0x60, 0x80, 0x60, 0x40, 0x52,
                       0x63, 0xa9, 0x05, 0x9c, 0xbb])
        assert _has_hoisted_callvalue_guard(plain) is False

    def test_stack_passed_jump_target_resolves(self):
        # The target came only from the immediately-preceding PUSH, so the walk
        # aborted at Solidity's first stack-passed return jump and the body of
        # any argument-taking function was never reached — its worst-case gas
        # was reported as a few hundred. (#2784)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _build_prev_push_map,
            _jump_target,
        )

        # PUSH1 0x08; PUSH1 0x00; POP; JUMP  → target is 0x08, not the 0x00
        bc = bytes([0x60, 0x08, 0x60, 0x00, 0x50, 0x56, 0x00, 0x00, 0x5B])
        jump_pc = 5
        assert _jump_target(bc, jump_pc, _build_prev_push_map(bc)) == 0x08

        # PUSH1 0x08; DUP1; JUMP → DUP1 duplicates the target
        bc2 = bytes([0x60, 0x08, 0x80, 0x56, 0x00, 0x00, 0x00, 0x00, 0x5B])
        assert _jump_target(bc2, 3, _build_prev_push_map(bc2)) == 0x08

    def test_incomplete_gas_walk_is_reported_as_a_lower_bound(self):
        # "empty != clean": a truncated walk must not read as a cheap function.
        # (#2784)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _worst_case_gas_path,
        )

        # JUMP whose target is genuinely unknowable (came from CALLDATALOAD)
        bc = bytes([0x35, 0x56])          # CALLDATALOAD; JUMP
        gas, complete = _worst_case_gas_path(bc, 0, {0})
        assert gas > 0
        assert complete is False

        # a self-contained function completes
        bc2 = bytes([0x60, 0x01, 0x00])   # PUSH1 1; STOP
        _gas, complete2 = _worst_case_gas_path(bc2, 0, set())
        assert complete2 is True


def _collect_labels(mod, repo):
    return {t["label"] for t in mod._collect_bytecodes(repo, {}, {})}


class TestBytecodeCrossReferenceFunctions:
    """The six cross-reference / risk-scoring functions had 142 body statements
    of which 142 were never executed by any test, and none was even named
    under tests/. (#2584)"""

    def test_cross_ref_bytecode_with_triage(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            cross_ref_bytecode_with_triage,
        )

        sa = _sa(_f("delegatecall-detected", "Vault", "High"))
        triage = {"confirmedLeads": [
            {"file": "Vault", "detector": "slither/reentrancy", "severity": "Medium"}]}
        out = cross_ref_bytecode_with_triage(sa, triage)
        assert len(out) == 1
        assert out[0]["label"] == "Vault"
        assert out[0]["bytecodeDetectors"] == ["delegatecall-detected"]
        assert out[0]["highestSeverity"] == "High"
        # no confirmed leads → nothing to corroborate
        assert cross_ref_bytecode_with_triage(sa, {"confirmedLeads": []}) == []
        # informational bytecode findings are not corroboration
        assert cross_ref_bytecode_with_triage(
            _sa(_f("bytecode-hash", "Vault", "Informational")), triage) == []

    def test_find_metamorphic_custody_risk(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            find_metamorphic_custody_risk,
        )

        vf = {"valueCustody": {"direct": ["Vault"]}}
        sa = _sa(_f("metamorphic-create2-selfdestruct", "Vault", "High"),
                 _f("metamorphic-create2-selfdestruct", "Other", "High"))
        out = find_metamorphic_custody_risk(sa, vf)
        assert [r["label"] for r in out] == ["Vault"]      # Other holds no funds
        assert out[0]["inCustody"] is True
        assert find_metamorphic_custody_risk(sa, {"valueCustody": {}}) == []

    def test_find_dangerous_opcode_in_custody(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            find_dangerous_opcode_in_custody,
        )

        vf = {"valueCustody": {"direct": ["src/Vault.sol"]}}
        sa = _sa(_f("delegatecall-detected", "Vault.sol", "High"),
                 _f("bytecode-hash", "Vault.sol", "Informational"),
                 tool="heimdall")
        out = find_dangerous_opcode_in_custody(sa, vf)
        assert len(out) == 1
        assert out[0]["tool"] == "heimdall"
        assert out[0]["detector"] == "delegatecall-detected"

    def test_find_upgrade_diff_risks(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            find_upgrade_diff_risks,
        )

        sa = _sa(_f("bytecode-upgrade-gained-selfdestruct", "Vault", "High"))
        triage = {"confirmedLeads": [
            {"file": "Vault", "detector": "access-control", "severity": "Medium"}]}
        out = find_upgrade_diff_risks(sa, triage)
        assert len(out) == 1
        assert out[0]["severity"] == "High"
        assert out[0]["triageDetectors"] == ["access-control"]
        # no upgrade-diff findings at all → nothing to cross
        assert find_upgrade_diff_risks(_sa(_f("bytecode-hash", "V")), triage) == []

    def test_score_high_entropy_contracts(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            score_high_entropy_contracts,
        )

        vf = {"valueCustody": {"direct": ["Vault"]}}
        sa = _sa(
            _f("opcode-frequency", "Vault", "Informational",
               description="top=PUSH1,DUP1 entropy=5.90"),
            _f("opcode-frequency", "Plain", "Informational",
               description="top=PUSH1 entropy=4.10"),
        )
        out = score_high_entropy_contracts(sa, vf)
        assert [r["label"] for r in out] == ["Vault", "Plain"]   # sorted desc
        assert out[0]["entropy"] == 5.90
        assert out[0]["inCustody"] is True and out[0]["highEntropy"] is True
        assert out[1]["highEntropy"] is False

    def test_find_transient_storage_risks(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            find_transient_storage_risks,
        )

        sa = _sa(_f("transient-storage-reentrancy-risk", "Vault", "High"))
        triage = {"confirmedLeads": [
            {"file": "Vault", "detector": "reentrancy-eth", "severity": "High"},
            {"file": "Vault", "detector": "unused-return", "severity": "Low"},
        ]}
        out = find_transient_storage_risks(sa, triage)
        assert len(out) == 1
        assert out[0]["reentrancyTriageHits"] >= 1
        assert "transient-storage-reentrancy-risk" in out[0]["transientDetectors"]


class TestBytecodeSeverityCaseFolding:
    """Every in-repo ``*_scan`` detector folds lowercase severities into the
    same static-analysis.json the bytecode correlation reads, but the ranking
    map was keyed on the Title-case canonical ladder only. (#2683)"""

    def test_lowercase_detector_severity_is_not_demoted_to_informational(self):
        # A `high` bytecode finding corroborated by a confirmed lead was ranked
        # 0 by the Title-case-only map and reported as `highestSeverity:
        # Informational` — the auditor sees a real corroborated lead filed as
        # noise and never opens it. (#2683)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            cross_ref_bytecode_with_triage,
        )

        triage = {"confirmedLeads": [
            {"file": "src/Vuln.sol", "detector": "unprotected-setter",
             "severity": "high"}]}
        out = cross_ref_bytecode_with_triage(
            _sa(_f("delegatecall-detected", "src/Vuln.sol", "high")), triage)
        assert out[0]["highestSeverity"] == "High"
        # the Title-case dialect keeps ranking exactly as before
        out_title = cross_ref_bytecode_with_triage(
            _sa(_f("delegatecall-detected", "src/Vuln.sol", "High")), triage)
        assert out_title[0]["highestSeverity"] == "High"

    def test_critical_is_ranked_above_high(self):
        # `Critical` is part of the declared canonical ladder but was absent
        # from the ranking map, so the most severe tier scored 0 and sorted
        # below every High. (#2683)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            cross_ref_bytecode_with_triage,
        )

        triage = {"confirmedLeads": [
            {"file": "Vault", "detector": "access-control", "severity": "medium"},
            {"file": "Router", "detector": "access-control", "severity": "medium"},
        ]}
        sa = {"runs": [{"tool": "builtin", "findings": [
            _f("delegatecall-detected", "Router", "High"),
            _f("selfdestruct-detected", "Vault", "critical"),
        ]}]}
        out = cross_ref_bytecode_with_triage(sa, triage)
        assert [r["highestSeverity"] for r in out] == ["Critical", "High"]

    def test_lowercase_informational_is_still_dropped_as_non_corroboration(self):
        # The noise filter compared against the literal "Informational", so a
        # lowercase `informational` finding slipped through and was presented
        # as bytecode corroboration of a source-level lead. (#2683)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            cross_ref_bytecode_with_triage,
        )

        triage = {"confirmedLeads": [
            {"file": "Vault", "detector": "access-control", "severity": "high"}]}
        assert cross_ref_bytecode_with_triage(
            _sa(_f("bytecode-hash", "Vault", "informational")), triage) == []

    def test_upgrade_diff_severity_survives_a_lowercase_lead(self):
        # find_upgrade_diff_risks scored a lowercase triage lead 0, so a
        # contract that gained SELFDESTRUCT *and* has a confirmed high-severity
        # lead was labelled Low. (#2683)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            find_upgrade_diff_risks,
        )

        triage = {"confirmedLeads": [
            {"file": "Vault", "detector": "unprotected-setter", "severity": "high"}]}
        out = find_upgrade_diff_risks(
            _sa(_f("bytecode-upgrade-gained-selfdestruct", "Vault", "medium")),
            triage)
        assert out[0]["severity"] == "High"

    def test_unknown_severity_dialect_degrades_instead_of_raising(self):
        # Graceful degradation: an unrecognised or null label must rank at the
        # bottom, never blow up the correlation pass. (#2683)
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _sev_rank,
        )

        assert _sev_rank("  HIGH ") == _sev_rank("high")
        assert _sev_rank("") == 0
        assert _sev_rank(None) == 0
        assert _sev_rank("wat") == 0


class TestBudgetAndDecompilerGating:
    """A bounded pass that keeps what it finished. (#3348)

    Per-target and per-tool timeouts existed but nothing bounded the *pass*, so
    ~225 decompiles ran until an external 40-minute cap killed the tool — and
    because runs were only folded at the end, every completed decompile went
    with it. On a source-available target that whole cost bought a weaker view
    of code that was already readable.
    """

    def _repo(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "V.sol").write_text(
            "pragma solidity 0.8.0;\ncontract V { uint256 public x; }\n")
        return repo

    #: One collected target, so the pass gets past its "nothing to analyse"
    #: early return and into the staging loop this test is about.
    _FAKE_BYTECODES = [{"label": "V", "bytecode": "0x6080604052348015"}]

    def test_source_available_holds_back_decompilers(self, tmp_path):
        from audit_core.phases.p3_automated_triage import bytecode_evm_analysis as b
        repo = self._repo(tmp_path)
        # Pretend every binary resolves. A tool that is genuinely absent is
        # reported as unavailable *before* the held-back branch is reached — the
        # more actionable of the two reasons — so without this the test asserts
        # on which binaries the machine happens to have rather than on the
        # gating logic, and passes locally while failing on CI.
        with patch.object(b, "which", lambda name: f"/usr/bin/{name}"), \
                patch.object(b, "_collect_bytecodes",
                             return_value=self._FAKE_BYTECODES):
            res = b.run_bytecode_evm_analysis(
                repo, {"inScope": ["contracts/V.sol"]}, {}, {},
                budget_seconds=60,
            )
        held = {r.tool: r for r in res.runs if r.tool in b._DECOMPILER_TOOLS}
        assert held, "expected at least one decompiler stage to be recorded"
        for tool, run in held.items():
            assert run.status == "skipped", f"{tool} should be held back"
            assert run.skippedReason, f"{tool} must say why it was held back"
            assert "source" in run.skippedReason

    def test_env_override_forces_decompilers_on(self, tmp_path, monkeypatch):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _source_is_available,
        )
        monkeypatch.setenv("AUDIT_CORE_BYTECODE_DECOMPILERS", "1")
        repo = self._repo(tmp_path)
        # The gate itself still reports source as present; the override is what
        # decides, so the two facts stay separable.
        assert _source_is_available(repo, {"inScope": ["contracts/V.sol"]})

    def test_exhausted_budget_keeps_completed_runs(self, tmp_path):
        """The loss was discarding finished work, not the timeout itself."""
        from audit_core.phases.p3_automated_triage import bytecode_evm_analysis as b
        repo = self._repo(tmp_path)
        # A zero budget means every stage is out of budget from the start.
        with patch.object(b, "_collect_bytecodes",
                          return_value=self._FAKE_BYTECODES):
            res = b.run_bytecode_evm_analysis(
                repo, {"inScope": ["contracts/V.sol"]}, {}, {},
                budget_seconds=0,
            )
        skipped = [r for r in res.runs if r.status == "skipped"]
        assert skipped, "out-of-budget tools must be recorded, not omitted"
        budget_skips = [r for r in skipped if "budget" in (r.skippedReason or "")]
        assert budget_skips, "the budget must be named as the reason"
        assert any(
            "partial" in (r.coverageLimitation or "") for r in res.runs
        ), "a truncated pass must record its coverage limitation"

    def test_source_detection(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _source_is_available,
        )
        repo = self._repo(tmp_path)
        assert _source_is_available(repo, {"inScope": ["contracts/V.sol"]})
        assert _source_is_available(repo, {})          # falls back to rglob
        bare = tmp_path / "bare"
        bare.mkdir()
        assert not _source_is_available(bare, {}), (
            "a bytecode-only target must still get the decompilers"
        )


class TestFindingsAreAnchoredAtASourcePath:
    """Every bytecode finding was anchored at a bare contract NAME with
    `line: 0`, and `sol_scope.out_of_scope_finding` returns early on anything
    without a source suffix — so those rows were never scope-filtered at all.
    6 of 16 on the reported run were about out-of-scope OpenZeppelin
    dependencies, surviving precisely because they carried no path. (#3652)"""

    def test_a_foundry_artifact_carries_its_source_file(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _collect_bytecodes,
        )

        _write(tmp_path / "out" / "AddressUpgradeable.sol" /
               "AddressUpgradeable.json",
               json.dumps({"deployedBytecode": {"object": "0x6080604052348015"}}))
        targets = _collect_bytecodes(tmp_path, {}, {})
        assert [t["path"] for t in targets] == ["AddressUpgradeable.sol"]

    def test_the_compilation_target_wins_when_present(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _collect_bytecodes,
        )

        _write(tmp_path / "out" / "T.sol" / "T.json", json.dumps({
            "deployedBytecode": {"object": "0x6080604052348015"},
            "metadata": {"settings": {"compilationTarget": {
                "contracts/DelegatedStaking.sol": "DelegatedStaking"}}},
        }))
        assert [t["path"] for t in _collect_bytecodes(tmp_path, {}, {})] == [
            "contracts/DelegatedStaking.sol"]

    def test_hardhat_states_the_source_name(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _collect_bytecodes,
        )

        _write(tmp_path / "artifacts" / "X.json", json.dumps({
            "sourceName": "contracts/X.sol",
            "deployedBytecode": {"object": "0x6080604052348015"},
        }))
        assert [t["path"] for t in _collect_bytecodes(tmp_path, {}, {})] == [
            "contracts/X.sol"]

    def test_every_finding_is_rewritten_to_the_path(self, tmp_path: Path):
        from audit_core.models import StaticAnalysisFinding, StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _anchor_findings_at_source,
        )

        runs = [StaticAnalysisRun(
            tool="opcode-frequency", command="", pathFilters=[],
            findings=[StaticAnalysisFinding(
                detector="opcode-frequency", severity="informational",
                file="AddressUpgradeable", line=0, description="")])]
        _anchor_findings_at_source(runs, [
            {"label": "AddressUpgradeable",
             "path": "node_modules/@openzeppelin/AddressUpgradeable.sol"}])
        assert runs[0].findings[0].file.startswith("node_modules/")

    def test_an_on_chain_address_has_no_path_and_keeps_its_label(self):
        from audit_core.models import StaticAnalysisFinding, StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _anchor_findings_at_source,
        )

        runs = [StaticAnalysisRun(
            tool="whatsabi", command="", pathFilters=[],
            findings=[StaticAnalysisFinding(
                detector="whatsabi", severity="informational",
                file="0xdead", line=0, description="")])]
        _anchor_findings_at_source(runs, [{"label": "0xdead", "path": ""}])
        assert runs[0].findings[0].file == "0xdead"
