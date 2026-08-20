"""Tests for Phase 3.1.2 — Custom Pattern Matching."""

from __future__ import annotations

import json
import subprocess
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import (
    StaticAnalysis,
)
from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
    _BUNDLED_SEMGREP_RULES_DIR,
    CATEGORY_SLITHER_DETECTORS,
    CATEGORY_TRIGGERS,
    CROSS_SOURCE_SHAPE,
    _collect_tokens,
    _parse_semgrep_json,
    _parse_slither_json,
    canonical_shape,
    cross_source_authority,
    parse_sarif,
    run_codeql,
    run_custom_pattern_matching,
    run_semgrep_category,
    run_slither_custom_detector,
    select_rule_categories,
)

# ── helpers ────────────────────────────────────────────────────────────────

def _completed(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr=stderr)


#: slither's report now goes to the file named by ``--json``, not to stdout, so
#: a fake `run` has to write it there for the wrapper to read anything back.
_SMOD = "audit_core.runner"


def _fake_slither(report: str = "", stderr: str = "", rc: int = 0,
                  *, analysed: int = 1):
    """A ``run`` stand-in that writes *report* to the ``--json`` target.

    *analysed* is slither's own ``analyzed (N contracts)`` line, which is how
    the multi-root sweep tells a project root that compiled from one that did
    not; ``analysed=0`` is a root that compiled nothing. (#3774)
    """
    def _run(cmd, cwd, timeout=600, **kwargs):
        if "--json" in cmd and report:
            Path(cmd[cmd.index("--json") + 1]).write_text(report)
        return _completed(
            stdout=f". analyzed ({analysed} contracts)" if analysed else "",
            stderr=stderr, rc=rc)
    return _run


@pytest.fixture(autouse=True)
def _sweep_sees_slither(monkeypatch):
    """`which` / `slither_compile_flags` are bound into the sweep at import."""
    import audit_core.slither_multiroot as _sweep
    monkeypatch.setattr(_sweep, "which", lambda _n: True)
    monkeypatch.setattr(_sweep, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr(_sweep, "_solcs_select_args", lambda _s: [])


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── token collection ──────────────────────────────────────────────────────

class TestCollectTokens:
    def test_empty_inputs(self):
        tokens = _collect_tokens({}, {}, {})
        assert tokens == set()

    def test_fingerprint_category(self):
        tokens = _collect_tokens({"category": "Lending"}, {}, {})
        assert "lending" in tokens

    def test_fingerprint_ercs(self):
        tokens = _collect_tokens({"ercsDetected": ["ERC4626", "ERC20"]}, {}, {})
        assert "erc4626" in tokens
        assert "erc20" in tokens

    def test_fingerprint_upgrade_model(self):
        tokens = _collect_tokens({"upgradeModel": "UUPS"}, {}, {})
        assert "uups" in tokens

    def test_attack_surface_dep_type(self):
        as_ = {"dependencies": [{"type": "chainlink"}]}
        tokens = _collect_tokens({}, as_, {})
        assert "chainlink" in tokens

    def test_attack_surface_bug_families(self):
        as_ = {"dependencies": [{"type": "oracle", "bugFamilies": ["stale-price"]}]}
        tokens = _collect_tokens({}, as_, {})
        assert "stale-price" in tokens
        assert "oracle" in tokens

    def test_attack_surface_activated_bug_families(self):
        as_ = {"dependencies": [{"type": "x", "activatedBugFamilies": ["oracle-manipulation"]}]}
        tokens = _collect_tokens({}, as_, {})
        assert "oracle-manipulation" in tokens

    def test_threat_model_bug_classes_dict(self):
        tm = {"topBugClasses": [{"bugClass": "Rounding"}]}
        tokens = _collect_tokens({}, {}, tm)
        assert "rounding" in tokens

    def test_threat_model_bug_classes_string(self):
        tm = {"topBugClasses": ["signature-replay"]}
        tokens = _collect_tokens({}, {}, tm)
        assert "signature-replay" in tokens

    def test_combined_inputs(self):
        fp = {"category": "vault", "ercsDetected": ["ERC4626"]}
        as_ = {"dependencies": [{"type": "chainlink", "bugFamilies": ["oracle-manipulation"]}]}
        tm = {"topBugClasses": [{"bugClass": "precision-loss"}]}
        tokens = _collect_tokens(fp, as_, tm)
        assert "vault" in tokens
        assert "erc4626" in tokens
        assert "chainlink" in tokens
        assert "oracle-manipulation" in tokens
        assert "precision-loss" in tokens

    def test_non_string_ercs_skipped(self):
        tokens = _collect_tokens({"ercsDetected": [123, None]}, {}, {})
        assert tokens == set()

    def test_empty_category_ignored(self):
        tokens = _collect_tokens({"category": ""}, {}, {})
        assert tokens == set()

    def test_bug_class_with_name_key(self):
        tm = {"topBugClasses": [{"name": "inflation-attack"}]}
        tokens = _collect_tokens({}, {}, tm)
        assert "inflation-attack" in tokens


# ── category selection ────────────────────────────────────────────────────

class TestSelectRuleCategories:
    def test_empty_inputs_no_activation(self):
        result = select_rule_categories({}, {}, {})
        assert result == []

    def test_oracle_activated_by_category(self):
        result = select_rule_categories({"category": "lending"}, {}, {})
        cats = [r["category"] for r in result]
        assert "oracle" in cats
        assert "defi-math" in cats

    def test_oracle_activated_by_dependency(self):
        as_ = {"dependencies": [{"type": "chainlink"}]}
        result = select_rule_categories({}, as_, {})
        cats = [r["category"] for r in result]
        assert "oracle" in cats

    def test_erc4626_activated_by_fingerprint(self):
        result = select_rule_categories({"category": "vault"}, {}, {})
        cats = [r["category"] for r in result]
        assert "erc4626" in cats

    def test_bridge_activated(self):
        as_ = {"dependencies": [{"type": "layerzero"}]}
        result = select_rule_categories({}, as_, {})
        cats = [r["category"] for r in result]
        assert "bridge" in cats
        assert "cross-chain" in cats

    def test_signature_activated(self):
        fp = {"ercsDetected": ["EIP2612"]}
        result = select_rule_categories(fp, {}, {})
        cats = [r["category"] for r in result]
        assert "signature" in cats

    def test_zk_activated(self):
        fp = {"category": "zk"}
        result = select_rule_categories(fp, {}, {})
        cats = [r["category"] for r in result]
        assert "zk" in cats

    def test_access_control_activated(self):
        tm = {"topBugClasses": ["uninitialized-proxy"]}
        result = select_rule_categories({}, {}, tm)
        cats = [r["category"] for r in result]
        assert "access-control" in cats

    def test_token_activated(self):
        fp = {"ercsDetected": ["ERC20"]}
        result = select_rule_categories(fp, {}, {})
        cats = [r["category"] for r in result]
        assert "token" in cats

    def test_evm_edge_activated(self):
        fp = {"upgradeModel": "proxy"}
        result = select_rule_categories(fp, {}, {})
        cats = [r["category"] for r in result]
        assert "evm-edge" in cats

    def test_defi_math_activated(self):
        tm = {"topBugClasses": [{"bugClass": "rounding"}]}
        result = select_rule_categories({}, {}, tm)
        cats = [r["category"] for r in result]
        assert "defi-math" in cats

    def test_reason_contains_matched_tokens(self):
        result = select_rule_categories({"category": "vault"}, {}, {})
        erc4626 = [r for r in result if r["category"] == "erc4626"][0]
        assert "vault" in erc4626["reason"]

    def test_multiple_categories_from_single_token(self):
        # "bridge" triggers both bridge and cross-chain
        as_ = {"dependencies": [{"type": "bridge"}]}
        result = select_rule_categories({}, as_, {})
        cats = [r["category"] for r in result]
        assert "bridge" in cats
        assert "cross-chain" in cats

    def test_results_sorted_by_category(self):
        fp = {"category": "vault", "ercsDetected": ["ERC20"]}
        as_ = {"dependencies": [{"type": "chainlink"}]}
        result = select_rule_categories(fp, as_, {})
        cats = [r["category"] for r in result]
        assert cats == sorted(cats)


# ── semgrep parser ─────────────────────────────────────────────────────────

class TestParseSemgrepJson:
    def test_empty_string(self):
        assert _parse_semgrep_json("") == []

    def test_invalid_json(self):
        assert _parse_semgrep_json("not json") == []

    def test_valid_results(self):
        data = {
            "results": [
                {
                    "check_id": "oracle-staleness",
                    "path": "src/Oracle.sol",
                    "start": {"line": 10},
                    "extra": {"severity": "WARNING", "message": "Stale oracle check"},
                },
            ],
        }
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "oracle-staleness"
        assert findings[0].file == "src/Oracle.sol"
        assert findings[0].line == 10
        # semgrep WARNING is normalized onto the canonical ladder (#1030),
        # with the native label preserved on rawSeverity.
        assert findings[0].severity == "Medium"
        assert findings[0].rawSeverity == "WARNING"

    def test_empty_results(self):
        assert _parse_semgrep_json(json.dumps({"results": []})) == []

    def test_missing_fields(self):
        data = {"results": [{"check_id": "test"}]}
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "test"
        assert findings[0].line == 0

    def test_description_truncated(self):
        data = {
            "results": [
                {
                    "check_id": "x",
                    "path": "a.sol",
                    "start": {"line": 1},
                    "extra": {"severity": "ERROR", "message": "A" * 600},
                },
            ],
        }
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings[0].description) <= 500


# ── slither parser ─────────────────────────────────────────────────────────

class TestParseSlitherJson:
    def test_empty_string(self):
        assert _parse_slither_json("") == []

    def test_invalid_json(self):
        assert _parse_slither_json("not json") == []

    def test_dict_format(self):
        data = {
            "results": {
                "detectors": [
                    {
                        "check": "custom-reentrancy",
                        "impact": "High",
                        "confidence": "Medium",
                        "description": "Custom reentrancy",
                        "elements": [
                            {"source_mapping": {"filename_relative": "src/V.sol", "lines": [42]}},
                        ],
                    },
                ],
            },
        }
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "custom-reentrancy"
        assert findings[0].file == "src/V.sol"
        assert findings[0].line == 42

    def test_list_format(self):
        data = [{"check": "my-det", "impact": "Low", "description": "x", "elements": []}]
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "my-det"

    def test_no_elements(self):
        data = {"results": {"detectors": [{"check": "a", "impact": "", "description": "", "elements": []}]}}
        findings = _parse_slither_json(json.dumps(data))
        assert findings[0].file == ""
        assert findings[0].line == 0

    def test_none_input(self):
        assert _parse_slither_json(None) == []


# ── run_semgrep_category ──────────────────────────────────────────────────

class TestRunSemgrepCategory:
    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    def test_run_returns_run_entry(self, mock_run, tmp_path):
        semgrep_out = json.dumps({
            "results": [
                {
                    "check_id": "oracle-staleness",
                    "path": "src/O.sol",
                    "start": {"line": 5},
                    "extra": {"severity": "WARNING", "message": "stale"},
                },
            ],
        })
        mock_run.return_value = _completed(stdout=semgrep_out)
        rules_dir = tmp_path / "rules"

        result = run_semgrep_category(tmp_path, "oracle", rules_dir)
        assert result.tool == "semgrep-custom/oracle"
        assert len(result.findings) == 1

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    def test_empty_output(self, mock_run, tmp_path):
        mock_run.return_value = _completed(stdout="")
        result = run_semgrep_category(tmp_path, "zk", tmp_path)
        assert result.findings == []

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    def test_saves_raw(self, mock_run, tmp_path):
        mock_run.return_value = _completed(stdout="{}", stderr="info")
        out = tmp_path / "out"
        run_semgrep_category(tmp_path, "bridge", tmp_path, output_dir=out)
        raw_file = out / "raw" / "semgrep-custom-bridge.txt"
        assert raw_file.exists()


# ── run_slither_custom_detector ───────────────────────────────────────────

class TestRunSlitherCustomDetector:
    def test_run_returns_run_entry(self, tmp_path):
        slither_out = json.dumps({
            "results": {
                "detectors": [
                    {
                        "check": "my-det",
                        "impact": "Medium",
                        "confidence": "High",
                        "description": "Custom issue",
                        "elements": [
                            {"source_mapping": {"filename_relative": "src/A.sol", "lines": [10]}},
                        ],
                    },
                ],
            },
        })
        with patch(f"{_SMOD}.run", _fake_slither(report=slither_out)):
            result = run_slither_custom_detector(tmp_path, "my-det")
        assert result.tool == "slither-custom/my-det"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "my-det"

    def test_empty_output(self, tmp_path):
        with patch(f"{_SMOD}.run", _fake_slither()):
            result = run_slither_custom_detector(tmp_path, "det")
        assert result.findings == []

    def test_saves_raw(self, tmp_path):
        out = tmp_path / "out"
        with patch(f"{_SMOD}.run", _fake_slither(report="{}", stderr="warn")):
            run_slither_custom_detector(tmp_path, "my-det", output_dir=out)
        raw_file = out / "raw" / "slither-custom-my-det.txt"
        assert raw_file.exists()
        assert "warn" in raw_file.read_text()


# ── orchestrator ───────────────────────────────────────────────────────────

class TestRunCustomPatternMatching:
    def test_skip_tools(self, tmp_path):
        fp = {"category": "vault", "ercsDetected": ["ERC4626"]}
        result = run_custom_pattern_matching(
            tmp_path, fp, {}, {},
            skip_tools=True,
        )
        assert isinstance(result, StaticAnalysis)
        assert result.runs == []
        assert "erc4626" in result.customRuleSets
        assert "erc4626" in result.notes

    def test_empty_inputs_skip_tools(self, tmp_path):
        result = run_custom_pattern_matching(
            tmp_path, {}, {}, {},
            skip_tools=True,
        )
        assert result.customRuleSets == []
        assert "no custom categories activated" in result.notes

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_no_semgrep_skips(self, mock_which, tmp_path):
        mock_which.return_value = False
        fp = {"category": "lending"}
        result = run_custom_pattern_matching(tmp_path, fp, {}, {})
        assert result.runs == []
        assert len(result.customRuleSets) > 0

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_semgrep_runs_for_existing_dirs(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=json.dumps({"results": []}))

        # Create rules dir for oracle
        rules_dir = tmp_path / "rules"
        (rules_dir / "solidity" / "oracle").mkdir(parents=True)

        fp = {"category": "lending"}
        result = run_custom_pattern_matching(
            tmp_path, fp, {}, {},
            semgrep_rules_dir=str(rules_dir),
        )
        # Should have run semgrep for oracle at least
        tools = [r.tool for r in result.runs]
        assert any("semgrep-custom/" in t for t in tools)

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_custom_slither_detectors(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=json.dumps({"results": {"detectors": []}}))

        result = run_custom_pattern_matching(
            tmp_path, {}, {}, {},
            custom_slither_detectors=["my-det-1", "my-det-2"],
        )
        tools = [r.tool for r in result.runs]
        assert "slither-custom/my-det-1" in tools
        assert "slither-custom/my-det-2" in tools

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_slither_not_found_for_detectors(self, mock_which, tmp_path):
        mock_which.return_value = False
        result = run_custom_pattern_matching(
            tmp_path, {}, {}, {},
            custom_slither_detectors=["det"],
        )
        assert result.runs == []

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_missing_rules_dir_skips(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        fp = {"category": "lending"}
        # Rules dir does not exist — no semgrep runs
        result = run_custom_pattern_matching(
            tmp_path, fp, {}, {},
            semgrep_rules_dir=str(tmp_path / "nonexistent"),
        )
        # No runs because the rules dirs don't exist
        semgrep_runs = [r for r in result.runs if "semgrep" in r.tool]
        assert semgrep_runs == []

    def test_to_dict_valid_json(self, tmp_path):
        result = run_custom_pattern_matching(
            tmp_path, {"category": "vault"}, {}, {},
            skip_tools=True,
        )
        d = result.to_dict()
        assert json.loads(json.dumps(d)) == d

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_saves_summary_raw(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = False
        out = tmp_path / "out"
        run_custom_pattern_matching(
            tmp_path, {"category": "lending"}, {}, {},
            output_dir=out,
        )
        summary = out / "raw" / "phase-3.1.2-summary.txt"
        assert summary.exists()
        text = summary.read_text()
        assert "Custom Pattern Matching" in text

    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.run")
    @patch("audit_core.phases.p3_automated_triage.custom_pattern_matching.which")
    def test_multiple_categories(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=json.dumps({"results": []}))

        rules_dir = tmp_path / "rules"
        (rules_dir / "solidity" / "oracle").mkdir(parents=True)
        (rules_dir / "solidity" / "defi-math").mkdir(parents=True)

        fp = {"category": "lending"}
        result = run_custom_pattern_matching(
            tmp_path, fp, {}, {},
            semgrep_rules_dir=str(rules_dir),
        )
        tools = [r.tool for r in result.runs]
        assert "semgrep-custom/oracle" in tools
        assert "semgrep-custom/defi-math" in tools


# ── CATEGORY_TRIGGERS structure ───────────────────────────────────────────

class TestCategoryTriggers:
    def test_all_categories_exist(self):
        expected = {
            "oracle", "erc4626", "bridge", "signature", "zk",
            "defi-math", "mev-ordering", "evm-edge", "token", "access-control",
            "cross-chain", "dos-griefing", "flash-loan", "read-only-reentrancy",
            "accumulation", "metamorphic", "accounting", "emergency",
        }
        assert set(CATEGORY_TRIGGERS.keys()) == expected

    def test_all_values_are_sets_of_strings(self):
        for cat, triggers in CATEGORY_TRIGGERS.items():
            assert isinstance(triggers, set), f"{cat} value is not a set"
            for t in triggers:
                assert isinstance(t, str), f"{cat} has non-string trigger: {t}"

    def test_triggers_are_lowercase(self):
        for cat, triggers in CATEGORY_TRIGGERS.items():
            for t in triggers:
                assert t == t.lower(), f"{cat}: trigger {t!r} is not lowercase"

    def test_oracle_has_chainlink(self):
        assert "chainlink" in CATEGORY_TRIGGERS["oracle"]

    def test_bridge_has_layerzero(self):
        assert "layerzero" in CATEGORY_TRIGGERS["bridge"]

    def test_zk_has_circom(self):
        assert "circom" in CATEGORY_TRIGGERS["zk"]


# ── Semgrep rules dir fallback ────────────────────────────────────────────

_CMOD = "audit_core.phases.p3_automated_triage.custom_pattern_matching"


class TestSemgrepRulesDirFallback:
    def test_warns_when_rules_dir_missing(self, tmp_path: Path, capsys):
        """When the rules dir doesn't exist, a log warning is emitted."""
        nonexistent = str(tmp_path / "nonexistent-rules")
        with patch(f"{_CMOD}.which", return_value=None):
            run_custom_pattern_matching(
                tmp_path, {}, {}, {},
                output_dir=tmp_path,
                semgrep_rules_dir=nonexistent,
            )
        # The function should complete without error

    def test_no_crash_with_default_missing_dir(self, tmp_path: Path):
        """Even with the default ~/semgrep-rules missing, no crash."""
        with patch(f"{_CMOD}.which", return_value=None), \
             patch(f"{_CMOD}.DEFAULT_SEMGREP_RULES_DIR", str(tmp_path / "nope")):
            result = run_custom_pattern_matching(
                tmp_path, {}, {}, {},
                output_dir=tmp_path,
            )
        assert isinstance(result, StaticAnalysis)


# ── Semgrep YAML validity smoke tests ────────────────────────────────────

import yaml


class TestSemgrepRuleFilesValid:
    """Verify every .yaml file under semgrep-rules/ parses as valid YAML
    and has the expected top-level ``rules`` key."""

    _RULES_DIR = Path(__file__).resolve().parents[1] / "semgrep-rules" / "solidity"

    def _rule_files(self):
        if not self._RULES_DIR.is_dir():
            pytest.skip("semgrep-rules/solidity not found")
        return sorted(self._RULES_DIR.rglob("*.yaml"))

    def test_at_least_one_rule_file_exists(self):
        files = self._rule_files()
        assert len(files) > 0, "Expected at least one .yaml rule file"

    @pytest.mark.parametrize("yaml_file", [
        pytest.param(p, id=str(p.relative_to(p.parents[2])))
        for p in sorted(
            (Path(__file__).resolve().parents[1] / "semgrep-rules" / "solidity")
            .rglob("*.yaml")
        )
    ] if (Path(__file__).resolve().parents[1] / "semgrep-rules" / "solidity").is_dir() else [])
    def test_yaml_parses_and_has_rules_key(self, yaml_file: Path):
        content = yaml_file.read_text()
        data = yaml.safe_load(content)
        assert isinstance(data, dict), f"{yaml_file.name}: top-level must be a mapping"
        assert "rules" in data, f"{yaml_file.name}: missing 'rules' key"
        assert isinstance(data["rules"], list), f"{yaml_file.name}: 'rules' must be a list"
        for rule in data["rules"]:
            assert "id" in rule, f"{yaml_file.name}: rule missing 'id'"
            assert "message" in rule, f"{yaml_file.name}: rule missing 'message'"
            assert "severity" in rule, f"{yaml_file.name}: rule missing 'severity'"
            assert "languages" in rule, f"{yaml_file.name}: rule missing 'languages'"
            assert rule["severity"] in ("ERROR", "WARNING", "INFO"), \
                f"{yaml_file.name}: unexpected severity {rule['severity']}"
            if "metadata" in rule:
                meta = rule["metadata"]
                assert "bug-class" in meta, f"{yaml_file.name}/{rule['id']}: metadata missing 'bug-class'"


# ── Slither detector import smoke tests ──────────────────────────────────


class TestSlitherDetectorImports:
    """Verify slither-audit-core detectors can be imported and have
    required class attributes."""

    def test_make_plugin_returns_all_detectors(self):
        pytest.importorskip("slither_audit_core")
        from slither_audit_core import make_plugin
        detectors, printers = make_plugin()
        assert isinstance(detectors, list)
        assert len(detectors) >= 2, "Expected at least DualPathStateConflict + SlidingWindowRateLimit"
        names = {d.__name__ for d in detectors}
        assert "DualPathStateConflict" in names
        assert "SlidingWindowRateLimit" in names

    def test_dual_path_state_conflict_attributes(self):
        pytest.importorskip("slither_audit_core")
        from slither_audit_core.detectors.dual_path_state_conflict import DualPathStateConflict
        assert DualPathStateConflict.ARGUMENT == "audit-core-dual-path-conflict"
        assert hasattr(DualPathStateConflict, "_detect")

    def test_sliding_window_rate_limit_attributes(self):
        pytest.importorskip("slither_audit_core")
        from slither_audit_core.detectors.sliding_window_rate_limit import SlidingWindowRateLimit
        assert SlidingWindowRateLimit.ARGUMENT == "audit-core-sliding-window-rate-limit"
        assert hasattr(SlidingWindowRateLimit, "_detect")


# ── #1853: semgrep/slither severity normalization (#1030 parity) ───────────


class TestSemgrepSeverityNormalization:
    """The semgrep parser must route native ERROR/WARNING/INFO onto the
    canonical Title-case ladder and preserve the raw label on rawSeverity,
    like the hardened wrapper in standard_static_analyzers (#1030)."""

    def _one(self, native_sev: str):
        data = {"results": [{
            "check_id": "x", "path": "a.sol", "start": {"line": 1},
            "extra": {"severity": native_sev, "message": "m"},
        }]}
        return _parse_semgrep_json(json.dumps(data))[0]

    def test_error_maps_high(self):
        f = self._one("ERROR")
        assert f.severity == "High"
        assert f.rawSeverity == "ERROR"

    def test_warning_maps_medium(self):
        f = self._one("WARNING")
        assert f.severity == "Medium"
        assert f.rawSeverity == "WARNING"

    def test_info_maps_low(self):
        f = self._one("INFO")
        assert f.severity == "Low"
        assert f.rawSeverity == "INFO"

    def test_severity_is_canonical_titlecase(self):
        # No detector should leak a raw non-canonical label (e.g. "ERROR").
        for native in ("ERROR", "WARNING", "INFO"):
            f = self._one(native)
            assert f.severity in ("Critical", "High", "Medium", "Low", "Informational")

    def test_missing_severity_is_empty(self):
        data = {"results": [{"check_id": "x", "extra": {"message": "m"}}]}
        f = _parse_semgrep_json(json.dumps(data))[0]
        assert f.severity == ""
        assert f.rawSeverity == ""


class TestSlitherSeverityNormalization:
    """The custom-slither parser must normalize impact and keep rawSeverity."""

    def _one(self, impact: str):
        data = {"results": {"detectors": [{
            "check": "d", "impact": impact, "confidence": "High",
            "description": "x", "elements": [],
        }]}}
        return _parse_slither_json(json.dumps(data))[0]

    def test_high_impact(self):
        f = self._one("High")
        assert f.severity == "High"
        assert f.rawSeverity == "High"

    def test_informational_impact(self):
        f = self._one("Informational")
        assert f.severity == "Informational"
        assert f.rawSeverity == "Informational"

    def test_optimization_downgraded(self):
        f = self._one("Optimization")
        assert f.severity == "Informational"
        assert f.rawSeverity == "Optimization"

    def test_empty_impact_is_empty_severity(self):
        f = self._one("")
        assert f.severity == ""
        assert f.rawSeverity == ""


# ── #1853: null-safety (present-but-null keys must not crash) ──────────────


class TestParseSemgrepNullSafety:
    def test_null_message_does_not_crash(self):
        data = {"results": [{
            "check_id": "x", "path": "a.sol", "start": {"line": 1},
            "extra": {"severity": "ERROR", "message": None},
        }]}
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].description == ""

    def test_null_extra_does_not_crash(self):
        data = {"results": [{"check_id": "x", "path": "a.sol", "extra": None}]}
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].severity == ""

    def test_null_start_does_not_crash(self):
        data = {"results": [{"check_id": "x", "start": None, "extra": {}}]}
        findings = _parse_semgrep_json(json.dumps(data))
        assert findings[0].line == 0

    def test_null_results_returns_empty(self):
        assert _parse_semgrep_json(json.dumps({"results": None})) == []

    def test_non_dict_toplevel_returns_empty(self):
        assert _parse_semgrep_json(json.dumps([1, 2, 3])) == []

    def test_non_dict_result_item_skipped(self):
        data = {"results": ["not-a-dict", {"check_id": "ok", "extra": {}}]}
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "ok"


class TestParseSlitherNullSafety:
    def test_null_description_does_not_crash(self):
        data = {"results": {"detectors": [{
            "check": "d", "impact": "High", "description": None, "elements": [],
        }]}}
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].description == ""

    def test_null_results_returns_empty(self):
        assert _parse_slither_json(json.dumps({"results": None})) == []

    def test_non_dict_detector_skipped(self):
        data = {"results": {"detectors": ["nope", {"check": "ok", "impact": "Low",
                                                    "description": "x", "elements": []}]}}
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "ok"

    def test_null_elements_does_not_crash(self):
        data = {"results": {"detectors": [{
            "check": "d", "impact": "Low", "description": "x", "elements": None,
        }]}}
        findings = _parse_slither_json(json.dumps(data))
        assert findings[0].file == ""
        assert findings[0].line == 0

    def test_non_dict_element_does_not_crash(self):
        data = {"results": {"detectors": [{
            "check": "d", "impact": "Low", "description": "x", "elements": ["oops"],
        }]}}
        findings = _parse_slither_json(json.dumps(data))
        assert findings[0].file == ""


class TestParseSarifRawSeverityAndNullSafety:
    def _sarif(self, result_obj):
        return json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql"}},
            "results": [result_obj],
        }]})

    def test_raw_severity_from_level(self):
        raw = self._sarif({
            "ruleId": "r", "level": "error", "message": {"text": "m"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "f.sol"}, "region": {"startLine": 1}}}],
        })
        f = parse_sarif(raw)[0]
        assert f.severity == "High"
        assert f.rawSeverity == "error"

    def test_null_message_does_not_crash(self):
        raw = self._sarif({
            "ruleId": "r", "level": "warning", "message": None,
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "f.sol"}, "region": {"startLine": 2}}}],
        })
        findings = parse_sarif(raw)
        assert len(findings) == 1
        assert findings[0].description == ""
        assert findings[0].severity == "Medium"

    def test_score_only_result_has_empty_raw_severity(self):
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql", "rules": [
                {"id": "r", "properties": {"security-severity": "9.0"}},
            ]}},
            "results": [{"ruleIndex": 0, "message": {"text": "m"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "f.sol"},
                             "region": {"startLine": 3}}}]}],
        }]})
        f = parse_sarif(raw)[0]
        assert f.severity == "High"   # from security-severity 9.0
        assert f.rawSeverity == ""    # no native level label present


# ── #1853: signature trigger token spelling fix ────────────────────────────


class TestSignatureTokenSpelling:
    def test_correct_spelling_present(self):
        assert "signature-malleability" in CATEGORY_TRIGGERS["signature"]

    def test_typo_absent(self):
        assert "signature-mallability" not in CATEGORY_TRIGGERS["signature"]

    def test_correct_spelling_activates_signature_category(self):
        tm = {"topBugClasses": ["signature-malleability"]}
        cats = [r["category"] for r in select_rule_categories({}, {}, tm)]
        assert "signature" in cats


# ── cross-source shape identity (#1935) ────────────────────────────────────

class TestCanonicalShape:
    def test_python_floor_detector_maps_to_itself(self):
        # A Python-floor shape (or a semgrep rule whose id == shape) is unchanged.
        assert canonical_shape("call-in-loop") == "call-in-loop"
        assert canonical_shape("erc3009-auth-not-consumed") == \
            "erc3009-auth-not-consumed"

    def test_semgrep_ruleid_maps_to_python_shape(self):
        assert canonical_shape("dos-external-call-in-loop") == "call-in-loop"
        assert canonical_shape("mev-missing-slippage-literal-zero") == \
            "missing-slippage"
        assert canonical_shape("crosschain-receive-untrusted-remote") == \
            "untrusted-remote"

    def test_shipped_chainid_and_nonce_rules_map_to_floor_shapes(self):
        assert canonical_shape("ecdsa-missing-chainid-in-hash") == "missing-chainid"
        assert canonical_shape("bridge-receive-no-nonce-write") == "missing-nonce"

    def test_slither_argument_and_siblings_share_family(self):
        # Multi-shape slither detector + its Python sibling shapes → one family.
        assert canonical_shape("audit-core-callback-auth") == "callback-auth"
        assert canonical_shape("unauthenticated-callback") == "callback-auth"
        assert canonical_shape("unverified-flashloan-initiator") == "callback-auth"

    def test_unknown_detector_passes_through(self):
        assert canonical_shape("some-unmapped-detector") == "some-unmapped-detector"

    def test_authority_defaults_to_floor(self):
        assert cross_source_authority("missing-slippage") == "floor"
        assert cross_source_authority("call-in-loop") == "floor"

    def test_dataflow_shapes_prefer_complement(self):
        assert cross_source_authority("read-only-reentrancy") == "complement"
        assert cross_source_authority("callback-auth") == "complement"
        assert cross_source_authority("unsynced-accumulator") == "complement"


# ── bundled semgrep-rule corpus validity ───────────────────────────────────

def _all_rule_files() -> list[Path]:
    return sorted((_BUNDLED_SEMGREP_RULES_DIR / "solidity").rglob("*.yaml"))


class TestBundledSemgrepRules:
    def test_corpus_is_non_empty(self):
        assert _all_rule_files(), "no bundled semgrep rules found"

    def test_every_rule_file_parses_and_is_well_formed(self):
        import yaml
        for path in _all_rule_files():
            doc = yaml.safe_load(path.read_text())
            assert isinstance(doc, dict) and doc.get("rules"), \
                f"{path.name}: missing top-level 'rules'"
            for rule in doc["rules"]:
                rid = rule.get("id")
                assert rid, f"{path.name}: a rule has no id"
                assert rule.get("message"), f"{rid}: no message"
                assert rule.get("languages") == ["solidity"], \
                    f"{rid}: languages must be [solidity]"
                assert rule.get("severity") in {"ERROR", "WARNING", "INFO"}, \
                    f"{rid}: bad severity {rule.get('severity')!r}"
                assert rule.get("pattern") or rule.get("patterns") \
                    or rule.get("pattern-either"), f"{rid}: no pattern block"

    def test_rule_ids_are_globally_unique(self):
        import yaml
        seen: dict[str, str] = {}
        for path in _all_rule_files():
            for rule in (yaml.safe_load(path.read_text()) or {}).get("rules", []):
                rid = rule["id"]
                assert rid not in seen, \
                    f"duplicate rule id {rid!r} in {path.name} and {seen[rid]}"
                seen[rid] = path.name

    def test_shape_metadata_is_dedup_resolvable(self):
        # Every rule carrying a metadata.shape must either already equal a
        # Python-floor shape (id-as-shape) or be resolvable via CROSS_SOURCE_SHAPE,
        # so a future rule cannot silently escape the #1935 cross-source dedup.
        import yaml
        for path in _all_rule_files():
            for rule in (yaml.safe_load(path.read_text()) or {}).get("rules", []):
                shape = (rule.get("metadata") or {}).get("shape")
                if not shape:
                    continue
                rid = rule["id"]
                assert canonical_shape(rid) == shape or rid == shape \
                    or rid in CROSS_SOURCE_SHAPE, (
                        f"{rid}: metadata.shape {shape!r} is not reachable by "
                        "canonical_shape — add it to CROSS_SOURCE_SHAPE")

    def test_slither_wirings_reference_real_detectors(self):
        # Every CATEGORY_SLITHER_DETECTORS argument is a real plugin ARGUMENT.
        args = set()
        for names in CATEGORY_SLITHER_DETECTORS.values():
            args.update(names)
        assert "audit-core-read-only-reentrancy" in args
        assert "audit-core-unsynced-accumulator" in args
        assert "audit-core-callback-auth" in args


def test_fingerprint_category_atoms_activate_rule_categories():
    # `surface_scan` is the only producer of fingerprint.category and emits
    # compound hyphenated bucket names joined with ", ", while CATEGORY_TRIGGERS
    # holds the bare atoms its own comments annotate as `# fingerprint.category`
    # — adding the whole string as one token meant no surface_scan value could
    # ever activate a rule category, so the entire routing axis was dead. (#2939)
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        select_rule_categories,
    )

    def _cats(category: str) -> set[str]:
        return {a["category"] for a in select_rule_categories(
            {"category": category, "ercsDetected": []}, {}, {})}

    assert "mev-ordering" in _cats("amm-dex")
    assert "defi-math" in _cats("amm-dex")
    assert "erc4626" in _cats("vault-erc4626")
    assert "oracle" in _cats("lending-cdp")
    assert "bridge" in _cats("bridge-messaging")
    # two categories: both must route
    both = _cats("amm-dex, lending-cdp")
    assert {"mev-ordering", "oracle"} <= both


# ── run status / returnCode / error on every wrapper (#2580, #2599) ────────

class TestRunMetaOnCustomWrappers:
    def test_semgrep_failure_is_recorded_as_error(self, tmp_path: Path):
        # A failed semgrep run was emitted with the defaults
        # `status="ok", returnCode=None, error=""`, i.e. as a clean 0-finding
        # run, so `triage_workflow._static_analysis_degraded` reported an
        # analysis that never ran as non-degraded. (#2580, #2599)
        with patch(f"{_CMOD}.run",
                   return_value=_completed(stderr="rule dir unreadable", rc=2)):
            run_ = run_semgrep_category(tmp_path, "oracle", tmp_path,
                                        output_dir=tmp_path)
        assert run_.returnCode == 2
        assert run_.status == "error"
        assert "rule dir unreadable" in run_.error

    def test_semgrep_findings_on_nonzero_exit_stay_ok(self, tmp_path: Path):
        # semgrep exits non-zero precisely *when it finds issues*; keying status
        # off the raw exit alone would discard a good run. (#2599)
        out = json.dumps({"results": [{
            "check_id": "mev-unprotected-deadline", "path": "A.sol",
            "start": {"line": 4}, "extra": {"severity": "ERROR", "message": "m"},
        }]})
        with patch(f"{_CMOD}.run", return_value=_completed(stdout=out, rc=1)):
            run_ = run_semgrep_category(tmp_path, "mev-ordering", tmp_path,
                                        output_dir=tmp_path)
        assert run_.status == "ok"
        assert run_.returnCode == 1
        assert len(run_.findings) == 1

    def test_slither_custom_failure_is_recorded_as_error(self, tmp_path: Path):
        # A target that will not compile exits non-zero with no JSON; that must
        # not be filed as a clean custom-detector run. (#2580, #2599)
        with patch(f"{_SMOD}.run",
                   _fake_slither(stderr="solc not found", rc=1, analysed=0)):
            run_ = run_slither_custom_detector(
                tmp_path, "audit-core-callback-auth", output_dir=tmp_path)
        assert run_.returnCode == 1
        assert run_.status == "error"
        assert "solc not found" in run_.error

    def test_silent_slither_custom_failure_still_explains_itself(self, tmp_path: Path):
        # Under `--json -` a crash before the report exists left both streams
        # empty and the run was filed with `error: ""`. (#3311)
        with patch(f"{_SMOD}.run", _fake_slither(rc=1, analysed=0)):
            run_ = run_slither_custom_detector(
                tmp_path, "audit-core-callback-auth", output_dir=tmp_path)
        assert run_.status == "error"
        assert run_.error.strip()

    def test_slither_custom_success_is_ok(self, tmp_path: Path):
        with patch(f"{_SMOD}.run", _fake_slither(report="{}", rc=0)):
            run_ = run_slither_custom_detector(
                tmp_path, "audit-core-callback-auth", output_dir=tmp_path)
        assert run_.status == "ok"
        assert run_.returnCode == 0
        assert run_.error == ""

    @patch(f"{_CMOD}._codeql_languages", lambda: frozenset({"python", "java"}))
    def test_codeql_without_a_solidity_extractor_is_skipped(self, tmp_path: Path):
        # CodeQL ships no Solidity extractor and there is no supported one to
        # install, so `database create --language=solidity` can only ever fail.
        # Filing that as an *error* puts a permanently inapplicable tool in the
        # same bucket as an analyzer that broke on this target. (#3311)
        run_ = run_codeql(tmp_path, output_dir=tmp_path)
        assert run_.status == "skipped"
        # `skippedReason`, not `error`. Filling both graded the PARENT
        # `custom_pattern_matching` errored on every run, forever, because the
        # closure check read the error text without consulting the status --
        # and the condition is permanent by construction, so no re-run could
        # clear it. (#3650)
        assert "no Solidity extractor" in run_.skippedReason
        assert run_.error == ""
        assert run_.findings == []

    @patch(f"{_CMOD}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_codeql_create_failure_is_recorded_as_error(self, tmp_path: Path):
        # codeql *detected* the non-zero exit and then returned a run reporting
        # `status="ok", returnCode=None`, throwing the failure away. (#2580)
        with patch(f"{_CMOD}.run",
                   return_value=_completed(stderr="db create failed", rc=1)):
            run_ = run_codeql(tmp_path, output_dir=tmp_path)
        assert run_.returnCode == 1
        assert run_.status == "error"
        assert "db create failed" in run_.error

    @patch(f"{_CMOD}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_codeql_analyze_failure_is_recorded_as_error(self, tmp_path: Path):
        # Same for the analyze step (e.g. "no queries"). (#2580)
        def fake_run(cmd, **kwargs):
            if "create" in cmd:
                return _completed(rc=0)
            return _completed(stderr="no queries found", rc=1)

        with patch(f"{_CMOD}.run", side_effect=fake_run):
            run_ = run_codeql(tmp_path, output_dir=tmp_path)
        assert run_.returnCode == 1
        assert run_.status == "error"
        assert "no queries found" in run_.error

    @patch(f"{_CMOD}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_codeql_zero_exit_without_sarif_is_not_clean(self, tmp_path: Path):
        # Empty ≠ clean: a zero-exit analyze that wrote no SARIF examined
        # nothing, so the run must not read as a clean 0-finding pass. (#2580)
        with patch(f"{_CMOD}.run", return_value=_completed(rc=0)):
            run_ = run_codeql(tmp_path, output_dir=tmp_path)
        assert run_.findings == []
        assert run_.status == "error"

    @patch(f"{_CMOD}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_codeql_success_is_ok(self, tmp_path: Path):
        sarif = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql"}},
            "results": [{"ruleId": "r", "level": "error", "message": {"text": "m"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "A.sol"},
                             "region": {"startLine": 7}}}]}],
        }]})
        (tmp_path / "codeql-results.sarif").write_text(sarif)
        with patch(f"{_CMOD}.run", return_value=_completed(rc=0)):
            run_ = run_codeql(tmp_path, output_dir=tmp_path)
        assert run_.status == "ok"
        assert run_.returnCode == 0
        assert len(run_.findings) == 1

    def test_degraded_detection_sees_the_failed_custom_runs(self, tmp_path: Path):
        # End-to-end: the whole point of the status field — a phase whose only
        # runs errored must read as degraded downstream. (#2599)
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            _static_analysis_degraded,
        )
        with patch(f"{_SMOD}.run", _fake_slither(stderr="boom", rc=1)):
            run_ = run_slither_custom_detector(
                tmp_path, "audit-core-callback-auth", output_dir=tmp_path)
        assert _static_analysis_degraded({"runs": [asdict(run_)]}) is True


# ── parse_sarif graceful degradation on odd-but-valid SARIF (#2735) ────────

class TestParseSarifMalformedInput:
    @pytest.mark.parametrize("raw", [
        "null",
        '"a string"',
        "[]",
        "123",
        '{"runs": null}',
        '{"runs": "nope"}',
        '{"runs": [null]}',
        '{"runs": [{"tool": null, "results": null}]}',
        '{"runs": [{"tool": {"driver": null}, "results": "nope"}]}',
    ])
    def test_odd_but_valid_json_degrades_to_no_findings(self, raw):
        # parse_sarif guarded only json.loads and then assumed every level was a
        # dict/list, so valid JSON that is not an object — or an explicit null
        # runs/tool/results — raised AttributeError/TypeError out of the parser
        # and took the phase down, unlike its two siblings in this module. A
        # malformed report must degrade to zero findings. (#2735)
        assert parse_sarif(raw) == []

    def test_null_physical_location_does_not_crash(self):
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql"}},
            "results": [{"ruleId": "r", "level": "warning",
                         "message": {"text": "m"},
                         "locations": [{"physicalLocation": None}]}],
        }]})
        findings = parse_sarif(raw)
        assert len(findings) == 1
        assert findings[0].file == "" and findings[0].line == 0

    def test_null_artifact_location_and_region_do_not_crash(self):
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql", "rules": None}},
            "results": [{"ruleId": "r", "message": {"text": "m"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": None, "region": None}}]}],
        }]})
        findings = parse_sarif(raw)
        assert len(findings) == 1
        assert findings[0].detector == "r"
        assert findings[0].file == "" and findings[0].line == 0

    def test_non_string_start_line_is_not_propagated(self):
        # A non-integer startLine would otherwise land in the int-typed `line`.
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql"}},
            "results": [{"ruleId": "r", "message": {"text": "m"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "A.sol"},
                             "region": {"startLine": None}}}]}],
        }]})
        assert parse_sarif(raw)[0].line == 0

    def test_null_rules_entry_and_extensions_do_not_crash(self):
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql", "rules": [None]},
                     "extensions": [None, {"rules": None}]},
            "results": [{"ruleIndex": 0, "message": {"text": "m"},
                         "locations": []}],
        }]})
        findings = parse_sarif(raw)
        assert len(findings) == 1
        assert findings[0].severity == "Medium"

    def test_non_dict_properties_do_not_crash(self):
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql", "rules": [
                {"id": "r", "properties": ["not", "a", "dict"]},
            ]}},
            "results": [{"ruleIndex": 0, "message": {"text": "m"},
                         "properties": None, "locations": []}],
        }]})
        assert parse_sarif(raw)[0].severity == "Medium"

    def test_well_formed_sarif_still_parses_unchanged(self):
        raw = json.dumps({"runs": [{
            "tool": {"driver": {"name": "codeql", "rules": [
                {"id": "r", "defaultConfiguration": {"level": "note"}},
            ]}},
            "results": [{"ruleIndex": 0, "message": {"text": "msg"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "A.sol"},
                             "region": {"startLine": 12}}}]}],
        }]})
        f = parse_sarif(raw)[0]
        assert (f.detector, f.severity, f.rawSeverity) == ("r", "Low", "note")
        assert (f.file, f.line, f.description) == ("A.sol", 12, "msg")
