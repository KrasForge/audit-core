"""Tests for Phase 3.1.3 — Bytecode / EVM Analysis."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
    TOOL_NAMES,
    _build_notes,
    _clean_hex,
    _collect_bytecodes,
    _parse_heimdall_output,
    _parse_mythril_json,
    _parse_panoramix_output,
    run_bytecode_evm_analysis,
    run_heimdall,
    run_mythril_bytecode,
    run_panoramix,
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


# ── heimdall parser ────────────────────────────────────────────────────────


class TestParseHeimdallOutput:
    def test_empty(self):
        assert _parse_heimdall_output("", "test") == []

    def test_warning_line(self):
        output = "Warning: unresolved jump destination"
        findings = _parse_heimdall_output(output, "Vault")
        assert len(findings) >= 1
        found_warning = [f for f in findings if f.severity == "Warning"]
        assert len(found_warning) == 1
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


# ── panoramix parser ──────────────────────────────────────────────────────


class TestParsePanoramixOutput:
    def test_empty(self):
        assert _parse_panoramix_output("", "test") == []

    def test_delegatecall(self):
        output = "DELEGATECALL(impl, data)"
        findings = _parse_panoramix_output(output, "Proxy")
        assert len(findings) == 1
        assert findings[0].detector == "delegatecall-detected"

    def test_selfdestruct(self):
        output = "selfdestruct(owner)"
        findings = _parse_panoramix_output(output, "V")
        detectors = [f.detector for f in findings]
        assert "selfdestruct-detected" in detectors

    def test_tx_origin(self):
        output = "require(tx.origin == owner)"
        findings = _parse_panoramix_output(output, "V")
        detectors = [f.detector for f in findings]
        assert "tx-origin-usage" in detectors

    def test_callcode(self):
        output = "callcode(gas, addr)"
        findings = _parse_panoramix_output(output, "V")
        detectors = [f.detector for f in findings]
        assert "callcode-detected" in detectors

    def test_clean_output(self):
        output = "function transfer(address to, uint amount) { }"
        findings = _parse_panoramix_output(output, "Token")
        assert findings == []

    def test_case_insensitive(self):
        output = "DELEGATECALL()"
        findings = _parse_panoramix_output(output, "V")
        assert len(findings) == 1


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
            result = run_heimdall(bc, tmp_path, output_dir=tmp_path)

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


class TestRunPanoramix:
    def test_with_findings(self, tmp_path: Path):
        bc = [{"label": "Proxy", "bytecode": "0x6060", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="delegatecall(impl)")
            result = run_panoramix(bc, tmp_path, output_dir=tmp_path)

        assert result.tool == "panoramix"
        assert len(result.findings) >= 1

    def test_no_findings(self, tmp_path: Path):
        bc = [{"label": "Token", "bytecode": "0x6060", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult(stdout="function transfer() {}")
            result = run_panoramix(bc, tmp_path, output_dir=tmp_path)

        assert result.findings == []

    def test_empty_bytecode(self, tmp_path: Path):
        bc = [{"label": "X", "bytecode": "", "source": "scope"}]
        with patch("audit_core.phases.p3_automated_triage.bytecode_evm_analysis.run") as m:
            m.return_value = _FakeResult()
            result = run_panoramix(bc, tmp_path, output_dir=tmp_path)

        assert result.findings == []
        m.assert_not_called()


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
        # Only the 3 built-in tools run (no external tools available)
        tools = {r.tool for r in result.runs}
        assert tools == {"opcode-frequency", "bytecode-similarity", "create2-metamorphic"}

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

        assert len(result.runs) == 4  # heimdall + 3 built-in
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
            if cmd[0] == "panoramix":
                return _FakeResult(stdout="function f() {}")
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
        assert "panoramix" in tools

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

        assert len(result.runs) == 4  # heimdall + 3 built-in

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
        assert "panoramix" in TOOL_NAMES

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
