"""Tests for Phase 6B — Semi-Automated Validation."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import audit_core.phases.p6_exploit_development.semi_automated_validation as mod
from audit_core.models import (
    CompilationResult,
    EconomicsTemplate,
    ExploitCandidate,
    ExploitValidation,
    IncentiveScreen,
)
from audit_core.phases.p6_exploit_development import poc_gate
from audit_core.phases.p6_exploit_development.semi_automated_validation import (
    _VALID_CLASSIFICATIONS,
    _count_signals,
    attribute_build_errors,
    check_poc_compilation,
    generate_red_team_checklists,
    prescreen_incentives,
    run_semi_automated_validation,
    simulate_with_tenderly,
    triage_candidates,
    validate_classifications,
)

# ── Sample data ──────────────────────────────────────────────────────────

def _cand(
    id="CAND-001",
    title="steal funds via flash loan",
    classification="theft",
    actor="attacker",
    privilege="untrusted",
    scaffold="Exploit_CAND_001.t.sol",
    flash_loan=True,
    tvl="$100M",
    gas="30 gwei",
) -> ExploitCandidate:
    return ExploitCandidate(
        id=id,
        title=title,
        sourcePhase="4.1",
        sourceId="F-001",
        requiredActor=actor,
        actorTrustLevel="untrusted" if privilege == "untrusted" else "",
        privilegeFlag=privilege,
        suggestedClassification=classification,
        pocScaffoldPath=scaffold,
        economicsTemplate=EconomicsTemplate(
            chainGasPrice=gas,
            flashLoanAvailable=flash_loan,
            tvlContext=tvl,
        ),
    )


SAMPLE_THREAT_MODEL = {
    "trustBoundaries": [
        {"name": "governance"},
        {"name": "keeper"},
    ],
    "assumptions": [
        "admin is trusted",
        {"description": "oracle is reliable"},
    ],
}

SAMPLE_SCOPE = {
    "target": {
        "chains": [{"name": "ethereum", "gasPrice": "30 gwei"}],
        "tvl": "$100M",
    }
}

SAMPLE_EXPLOIT_PREP = {
    "candidates": [
        {
            "id": "CAND-001",
            "title": "steal funds via flash loan",
            "sourcePhase": "4.1",
            "sourceId": "F-001",
            "requiredActor": "attacker",
            "actorTrustLevel": "untrusted",
            "privilegeFlag": "untrusted",
            "suggestedClassification": "theft",
            "pocScaffoldPath": "",
            "economicsTemplate": {
                "chainGasPrice": "30 gwei",
                "flashLoanAvailable": True,
                "tvlContext": "$100M",
                "notes": "",
            },
        },
        {
            "id": "CAND-002",
            "title": "Admin can freeze user funds permanently",
            "sourcePhase": "4.2",
            "sourceId": "F-002",
            "requiredActor": "admin",
            "actorTrustLevel": "trusted",
            "privilegeFlag": "trusted",
            "suggestedClassification": "permanent-freeze",
            "pocScaffoldPath": "",
            "economicsTemplate": {
                "chainGasPrice": "",
                "flashLoanAvailable": False,
                "tvlContext": "",
                "notes": "",
            },
        },
        {
            "id": "CAND-003",
            "title": "DoS via gas griefing",
            "sourcePhase": "4.3",
            "sourceId": "F-003",
            "requiredActor": "",
            "actorTrustLevel": "",
            "privilegeFlag": "unknown",
            "suggestedClassification": "dos",
            "pocScaffoldPath": "",
            "economicsTemplate": {
                "chainGasPrice": "",
                "flashLoanAvailable": False,
                "tvlContext": "",
                "notes": "",
            },
        },
    ],
    "privilegePreScreen": {
        "trustedActorCandidates": 1,
        "untrustedActorCandidates": 1,
        "unknownActorCandidates": 1,
    },
}


# ── Red-Team Checklist Generation ────────────────────────────────────────


class TestGenerateRedTeamChecklists:
    def test_basic(self):
        candidates = [_cand()]
        checklists = generate_red_team_checklists(candidates, SAMPLE_THREAT_MODEL)
        assert len(checklists) == 1
        assert checklists[0].candidateId == "CAND-001"
        assert len(checklists[0].checks) > 0

    def test_base_checks_always_present(self):
        candidates = [_cand(classification="")]
        checklists = generate_red_team_checklists(candidates, {})
        # 10 base checks always present
        assert len(checklists[0].checks) >= 10

    def test_theft_specific_checks(self):
        candidates = [_cand(classification="theft")]
        checklists = generate_red_team_checklists(candidates, {})
        questions = [c.question for c in checklists[0].checks]
        assert any("drain" in q.lower() for q in questions)

    def test_oracle_specific_checks(self):
        candidates = [_cand(classification="oracle-abuse")]
        checklists = generate_red_team_checklists(candidates, {})
        questions = [c.question for c in checklists[0].checks]
        assert any("manipulate" in q.lower() or "staleness" in q.lower() for q in questions)

    def test_trusted_actor_check_added(self):
        candidates = [_cand(privilege="trusted")]
        checklists = generate_red_team_checklists(candidates, {})
        questions = [c.question for c in checklists[0].checks]
        assert any("trusted actor" in q.lower() for q in questions)

    def test_dos_checks(self):
        candidates = [_cand(classification="dos")]
        checklists = generate_red_team_checklists(candidates, {})
        questions = [c.question for c in checklists[0].checks]
        assert any("griefer" in q.lower() or "bypass" in q.lower() for q in questions)

    def test_multiple_candidates(self):
        candidates = [_cand(id="C-1"), _cand(id="C-2")]
        checklists = generate_red_team_checklists(candidates, {})
        assert len(checklists) == 2
        assert checklists[0].candidateId == "C-1"
        assert checklists[1].candidateId == "C-2"

    def test_empty_candidates(self):
        assert generate_red_team_checklists([], {}) == []

    def test_misconfiguration_checks(self):
        candidates = [_cand(classification="misconfiguration")]
        checklists = generate_red_team_checklists(candidates, {})
        questions = [c.question for c in checklists[0].checks]
        assert any("trusted" in q.lower() or "bounds" in q.lower() for q in questions)


# ── PoC Compilation Check ───────────────────────────────────────────────


class TestCheckPocCompilation:
    def test_no_scaffold_path(self):
        candidates = [_cand(scaffold="")]
        results = check_poc_compilation(candidates, Path("/tmp"), skip_tools=True)
        assert len(results) == 1
        assert results[0].compiled is False
        assert "no scaffold path" in results[0].errors

    def test_scaffold_not_found(self, tmp_path):
        candidates = [_cand(scaffold="/nonexistent/file.sol")]
        results = check_poc_compilation(candidates, tmp_path, skip_tools=True)
        assert len(results) == 1
        assert results[0].compiled is False
        assert "not found" in results[0].errors

    def test_scaffold_exists_no_forge(self, tmp_path):
        scaffold = tmp_path / "Exploit_CAND_001.t.sol"
        scaffold.write_text("// test")
        candidates = [_cand(scaffold=str(scaffold))]
        results = check_poc_compilation(candidates, tmp_path, skip_tools=True)
        assert len(results) == 1
        assert results[0].compiled is False
        assert "forge not available" in results[0].errors

    def test_relative_scaffold_with_output_dir(self, tmp_path):
        scaffold_dir = tmp_path / "poc-scaffolds"
        scaffold_dir.mkdir()
        scaffold = scaffold_dir / "Exploit_CAND_001.t.sol"
        scaffold.write_text("// test")
        candidates = [_cand(scaffold="poc-scaffolds/Exploit_CAND_001.t.sol")]
        results = check_poc_compilation(
            candidates, tmp_path, output_dir=tmp_path, skip_tools=True,
        )
        assert results[0].errors == "forge not available"

    def test_multiple_candidates(self, tmp_path):
        candidates = [_cand(id="C-1", scaffold=""), _cand(id="C-2", scaffold="")]
        results = check_poc_compilation(candidates, tmp_path, skip_tools=True)
        assert len(results) == 2

    def test_empty_candidates(self, tmp_path):
        results = check_poc_compilation([], tmp_path, skip_tools=True)
        assert results == []

    def test_forge_build_targets_scaffold_not_repo(self, tmp_path, monkeypatch):
        """#1147 lock-in: forge build must target each candidate's scaffold
        (via --contracts), not compile the whole repo. Otherwise every
        candidate gets the same meaningless whole-repo result."""

        repo = tmp_path / "repo"
        repo.mkdir()
        scaffold_dir = tmp_path / "poc-scaffolds"
        scaffold_dir.mkdir()
        s1 = scaffold_dir / "Exploit_C_1.t.sol"
        s1.write_text("// c1")
        s2 = scaffold_dir / "Exploit_C_2.t.sol"
        s2.write_text("// c2")

        calls: list[list[str]] = []

        class _Proc:
            returncode = 0
            stdout = ""
            stderr = ""

        def _fake_run(cmd, cwd, timeout=600, env=None):
            calls.append(list(cmd))
            return _Proc()

        monkeypatch.setattr(mod, "which", lambda name: True)
        monkeypatch.setattr(mod, "run", _fake_run)

        candidates = [
            _cand(id="C-1", scaffold=str(s1)),
            _cand(id="C-2", scaffold=str(s2)),
        ]
        results = check_poc_compilation(candidates, repo, skip_tools=False)

        # ONE build over the scaffold DIRECTORY, not one per candidate. #1147's
        # requirement (a per-candidate verdict, never a whole-repo result copied
        # onto every row) is now met by attributing solc's own per-file
        # diagnostics from a single build. One build per candidate ran past the
        # 1800s MCP idle timeout on a 100-candidate target, while the same 100
        # suites compile and execute in 1.67s as one invocation. (#3438, #1147)
        assert len(calls) == 1
        assert "--contracts" in calls[0]
        # --contracts points at the scaffold tree, never at the repo root.
        assert str(scaffold_dir) in calls[0]
        assert str(repo) not in calls[0][calls[0].index("--contracts") + 1]
        assert all(r.compiled for r in results)
        assert {r.status for r in results} == {"compiled"}


# ── Incentive Pre-Screen ─────────────────────────────────────────────────


class TestPrescreenIncentives:
    def test_theft_profitable(self):
        candidates = [_cand(classification="theft")]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert screens[0].profitable == "likely"

    def test_dos_unlikely(self):
        candidates = [_cand(classification="dos")]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert screens[0].profitable == "unlikely"

    def test_permanent_freeze_unknown(self):
        candidates = [_cand(classification="permanent-freeze")]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert screens[0].profitable == "unknown"

    def test_flash_loan_capital(self):
        candidates = [_cand(classification="theft", flash_loan=True)]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert "flash loan" in screens[0].capitalRequired.lower()

    def test_no_flash_loan(self):
        candidates = [_cand(classification="theft", flash_loan=False)]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert screens[0].capitalRequired == "unknown"

    def test_replay_repeatable(self):
        candidates = [_cand(classification="replay")]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert screens[0].repeatable == "likely"

    def test_tvl_scaling(self):
        candidates = [_cand(classification="theft")]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert screens[0].scalesWithTvl == "likely"

    def test_notes_include_gas(self):
        candidates = [_cand()]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert "gas" in screens[0].notes.lower()

    def test_trusted_actor_note(self):
        candidates = [_cand(privilege="trusted")]
        screens = prescreen_incentives(candidates, SAMPLE_SCOPE)
        assert "trusted" in screens[0].notes.lower()

    def test_empty_scope(self):
        candidates = [_cand()]
        screens = prescreen_incentives(candidates, {})
        assert screens[0].candidateId == "CAND-001"

    def test_tvl_gas_sourced_from_economics_template(self):
        # #1159 lock-in: 6B.3 must source TVL/gas from the candidate's 6A
        # economicsTemplate (tvlContext/chainGasPrice), NOT scope.target.tvl /
        # chains[].gasPrice (fields that don't exist on TargetRepo/ChainEntry).
        candidates = [_cand(classification="theft", tvl="$500M", gas="99 gwei")]
        # Scope carries the old nonexistent-field values — they must be ignored.
        misleading_scope = {
            "target": {"tvl": "$1", "chains": [{"gasPrice": "1 gwei"}]},
        }
        screens = prescreen_incentives(candidates, misleading_scope)
        # Values come from the economicsTemplate, not the scope.
        assert "$500M" in screens[0].notes
        assert "99 gwei" in screens[0].notes
        assert "$1" not in screens[0].notes
        assert "1 gwei" not in screens[0].notes
        assert screens[0].scalesWithTvl == "likely"

    def test_no_tvl_gas_when_template_empty(self):
        # #1159 lock-in: when the economicsTemplate has no TVL/gas, 6B.3 must
        # degrade to "unknown"/no gas note and must NOT fall back to the
        # nonexistent scope fields to fill them.
        candidates = [_cand(classification="theft", tvl="", gas="")]
        scope_with_bogus_fields = {
            "target": {"tvl": "$1", "chains": [{"gasPrice": "1 gwei"}]},
        }
        screens = prescreen_incentives(candidates, scope_with_bogus_fields)
        assert screens[0].scalesWithTvl == "unknown"
        assert "gas" not in screens[0].notes.lower()

    def test_empty_candidates(self):
        assert prescreen_incentives([], SAMPLE_SCOPE) == []


# ── Classification Validation ────────────────────────────────────────────


class TestValidateClassifications:
    def test_valid_classification(self):
        candidates = [_cand(classification="theft")]
        count = validate_classifications(candidates, {})
        assert count == 1

    def test_invalid_classification_cleared(self):
        candidates = [_cand(classification="not-a-real-class")]
        count = validate_classifications(candidates, {})
        assert count == 0
        assert candidates[0].suggestedClassification == ""

    def test_empty_classification_trusted_inferred(self):
        candidates = [_cand(classification="", privilege="trusted")]
        count = validate_classifications(candidates, {})
        assert count == 1
        assert candidates[0].suggestedClassification == "trust-violation"

    def test_trusted_invalid_classification_reinferred(self):
        # A trusted actor carrying an INVALID class is cleared and then
        # re-inferred to trust-violation, not left blank. (#1164)
        candidates = [_cand(classification="not-a-real-class", privilege="trusted")]
        count = validate_classifications(candidates, {})
        assert count == 1
        assert candidates[0].suggestedClassification == "trust-violation"

    def test_all_valid_classifications(self):
        valid = [
            "theft", "insolvency", "permanent-freeze", "temporary-freeze",
            "dilution", "unfair-redemption", "governance-capture", "replay",
            "oracle-abuse", "dos", "misconfiguration", "trust-violation",
        ]
        candidates = [_cand(classification=c, id=f"C-{i}") for i, c in enumerate(valid)]
        count = validate_classifications(candidates, {})
        assert count == len(valid)

    def test_taxonomy_is_canonical_superset(self):
        # Lock-in for #1791: 6B must accept the canonical 12-category Phase 6.5
        # taxonomy PLUS the five extra classes 6A's _CLASSIFICATION_KEYWORDS
        # actually emits (unchecked-return, privilege-escalation,
        # rate-limit-bypass, state-corruption, storage-corruption) — 17 entries.
        # Dropping those five cleared valid 6A labels to "" (see #1791).
        canonical_twelve = {
            "theft", "insolvency", "permanent-freeze", "temporary-freeze",
            "dilution", "unfair-redemption", "governance-capture", "replay",
            "oracle-abuse", "dos", "misconfiguration", "trust-violation",
        }
        six_a_extras = {
            "unchecked-return", "privilege-escalation", "rate-limit-bypass",
            "state-corruption", "storage-corruption",
        }
        assert len(_VALID_CLASSIFICATIONS) == 17
        assert set(_VALID_CLASSIFICATIONS) == canonical_twelve | six_a_extras
        # Still lock-in for #1160: `information-leak` is a Phase 7 impact
        # category that 6A never emits, so it stays EXCLUDED here.
        assert "information-leak" not in _VALID_CLASSIFICATIONS

    def test_information_leak_classification_cleared(self):
        # A candidate mislabeled `information-leak` must no longer pass 6B.4
        # validation and must be cleared (#1160).
        candidates = [_cand(classification="information-leak")]
        count = validate_classifications(candidates, {})
        assert count == 0
        assert candidates[0].suggestedClassification == ""

    def test_six_a_emitted_classifications_accepted(self):
        # Lock-in for #1791: the five extra classifications 6A emits must
        # validate as valid and must NOT be cleared. Previously 6B's 12-class
        # set omitted them, so a candidate whose only label was e.g.
        # `privilege-escalation` was reset to "" and dropped from valid_count —
        # losing the signal that feeds triage and the economic model.
        six_a_extras = [
            "unchecked-return", "privilege-escalation", "rate-limit-bypass",
            "state-corruption", "storage-corruption",
        ]
        candidates = [
            _cand(id=f"C-{i}", classification=cls, privilege="untrusted")
            for i, cls in enumerate(six_a_extras)
        ]
        count = validate_classifications(candidates, {})
        assert count == len(six_a_extras)
        # Each label survives validation unchanged — none cleared to "".
        for cand, cls in zip(candidates, six_a_extras, strict=True):
            assert cand.suggestedClassification == cls

    def test_empty_candidates(self):
        assert validate_classifications([], {}) == 0

    def test_multiple_mixed(self):
        candidates = [
            _cand(id="C-1", classification="theft"),
            _cand(id="C-2", classification="bogus"),
            _cand(id="C-3", classification="dos"),
        ]
        count = validate_classifications(candidates, {})
        assert count == 2


# ── _count_signals ───────────────────────────────────────────────────────


class TestCountSignals:
    def test_max_signals(self):
        cand = _cand()
        comp = CompilationResult(candidateId="CAND-001", compiled=True)
        inc = IncentiveScreen(candidateId="CAND-001", profitable="likely")
        signals = _count_signals(cand, None, comp, inc)
        # classification valid + scaffold + compiled + profitable + untrusted + tvl = 6
        assert signals == 6

    def test_min_signals(self):
        cand = _cand(classification="", scaffold="", privilege="unknown", tvl="")
        signals = _count_signals(cand, None, None, None)
        assert signals == 0

    def test_compiled_adds_signal(self):
        cand = _cand(classification="", scaffold="", privilege="unknown", tvl="")
        comp = CompilationResult(compiled=True)
        s1 = _count_signals(cand, None, None, None)
        s2 = _count_signals(cand, None, comp, None)
        assert s2 == s1 + 1

    def test_profitable_adds_signal(self):
        cand = _cand(classification="", scaffold="", privilege="unknown", tvl="")
        inc = IncentiveScreen(profitable="likely")
        s1 = _count_signals(cand, None, None, None)
        s2 = _count_signals(cand, None, None, inc)
        assert s2 == s1 + 1


# ── Candidate Triage ─────────────────────────────────────────────────────


class TestTriageCandidates:
    def _run_triage(self, candidates, checklists=None, compilations=None, incentives=None):
        return triage_candidates(
            candidates,
            checklists or [],
            compilations or [],
            incentives or [],
        )

    def test_high_signal_prove_worthy(self):
        candidates = [_cand()]
        inc = [IncentiveScreen(candidateId="CAND-001", profitable="likely")]
        result = self._run_triage(candidates, incentives=inc)
        assert result[0].verdict == "prove-worthy"

    def test_low_signal_discard(self):
        candidates = [_cand(
            classification="", scaffold="", privilege="unknown", tvl="",
            flash_loan=False, gas="",
        )]
        result = self._run_triage(candidates)
        assert result[0].verdict == "discard"

    def test_trusted_actor_investigate(self):
        candidates = [_cand(privilege="trusted")]
        result = self._run_triage(candidates)
        assert result[0].verdict == "investigate"
        assert "trusted" in result[0].notes.lower()

    def test_dos_downgraded(self):
        # #1682: a DoS candidate whose economic incentive is *unlikely* must be
        # downgraded off prove-worthy, no matter how many confidence signals it
        # otherwise carries. The fixture is pinned so the base verdict is
        # unambiguously prove-worthy (5 signals) — valid classification, scaffold,
        # compiled PoC, untrusted actor, and TVL context — with the ONLY missing
        # signal being profitability ("unlikely"). That places the base decision
        # squarely on the prove-worthy side, so the assertion below fails loudly
        # if the low-incentive DoS override is ever removed or weakened.
        candidates = [_cand(classification="dos", privilege="untrusted")]
        inc = [IncentiveScreen(candidateId="CAND-001", profitable="unlikely")]
        comp = [CompilationResult(candidateId="CAND-001", compiled=True)]
        result = self._run_triage(candidates, compilations=comp, incentives=inc)
        # Pre-condition: without the override this candidate clears the
        # prove-worthy threshold (>= 4 signals), so the downgrade is doing real
        # work rather than trivially passing.
        assert result[0].confidenceSignals >= 4
        # The override must fire: unlikely-profit DoS is downgraded to investigate.
        assert result[0].verdict == "investigate"
        assert "downgraded" in result[0].notes.lower()

    def test_multiple_candidates_sorted(self):
        candidates = [
            _cand(id="C-1", classification="theft"),
            _cand(id="C-2", classification="", scaffold="", privilege="unknown", tvl=""),
        ]
        result = self._run_triage(candidates)
        # C-1 has more signals than C-2
        assert result[0].candidateId == "C-1"

    def test_classification_validated_flag(self):
        candidates = [_cand(classification="theft")]
        result = self._run_triage(candidates)
        assert result[0].classificationValidated is True

    def test_invalid_classification_not_validated(self):
        candidates = [_cand(classification="bogus")]
        result = self._run_triage(candidates)
        assert result[0].classificationValidated is False

    def test_empty_candidates(self):
        assert self._run_triage([]) == []

    def test_confidence_signals_populated(self):
        candidates = [_cand()]
        result = self._run_triage(candidates)
        assert result[0].confidenceSignals > 0

    def test_theft_without_economic_evidence_not_prove_worthy(self):
        # #1163 lock-in: `profitable` must come from economic evidence, not the
        # theft-like class label. A theft+untrusted+scaffold candidate that
        # carries NO value-at-risk evidence (empty economicsTemplate) must not
        # auto-reach prove-worthy — otherwise the label alone counts twice
        # (valid-classification + profitable) and manufactures confidence with
        # zero real validation.
        cand = _cand(
            classification="theft", privilege="untrusted",
            scaffold="Exploit_CAND_001.t.sol",
            tvl="", flash_loan=False, gas="",
        )
        screens = prescreen_incentives([cand], {})
        assert screens[0].profitable == "unknown"
        result = self._run_triage([cand], incentives=screens)
        assert result[0].verdict != "prove-worthy"

    def test_theft_with_economic_evidence_prove_worthy(self):
        # #1163 counterpart: with real value-at-risk evidence (tvlContext from
        # 6A economic modeling), the profitable signal is earned and the same
        # theft candidate legitimately reaches prove-worthy.
        cand = _cand(
            classification="theft", privilege="untrusted",
            scaffold="Exploit_CAND_001.t.sol",
            tvl="$100M",
        )
        screens = prescreen_incentives([cand], {})
        assert screens[0].profitable == "likely"
        result = self._run_triage([cand], incentives=screens)
        assert result[0].verdict == "prove-worthy"


# ── Orchestrator ─────────────────────────────────────────────────────────


class TestRunSemiAutomatedValidation:
    def test_full_pipeline(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        out = tmp_path / "output"

        result = run_semi_automated_validation(
            repo,
            SAMPLE_EXPLOIT_PREP,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            output_dir=out,
            skip_tools=True,
        )

        assert isinstance(result, ExploitValidation)
        assert len(result.redTeamChecklists) == 3
        assert len(result.compilationResults) == 3
        assert len(result.incentiveScreens) == 3
        assert len(result.validatedCandidates) == 3

    def test_to_dict(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()

        result = run_semi_automated_validation(
            repo,
            SAMPLE_EXPLOIT_PREP,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            skip_tools=True,
        )

        d = result.to_dict()
        assert isinstance(d, dict)
        assert "redTeamChecklists" in d
        assert "compilationResults" in d
        assert "incentiveScreens" in d
        assert "validatedCandidates" in d

    def test_serialization_roundtrip(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()

        result = run_semi_automated_validation(
            repo,
            SAMPLE_EXPLOIT_PREP,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            skip_tools=True,
        )

        serialized = json.dumps(result.to_dict())
        deserialized = json.loads(serialized)
        assert len(deserialized["validatedCandidates"]) == 3

    def test_empty_exploit_prep(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()

        result = run_semi_automated_validation(
            repo, {}, {}, {},
            skip_tools=True,
        )

        assert result.validatedCandidates == []
        assert result.redTeamChecklists == []

    def test_raw_summary_saved(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        out = tmp_path / "output"

        run_semi_automated_validation(
            repo,
            SAMPLE_EXPLOIT_PREP,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            output_dir=out,
            skip_tools=True,
        )

        raw = out / "raw" / "exploit-validation-summary.txt"
        assert raw.exists()
        data = json.loads(raw.read_text())
        assert "validatedCandidates" in data

    def test_candidate_reconstruction(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()

        result = run_semi_automated_validation(
            repo,
            SAMPLE_EXPLOIT_PREP,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            skip_tools=True,
        )

        # Verify reconstructed candidates were processed correctly
        ids = [v.candidateId for v in result.validatedCandidates]
        assert "CAND-001" in ids
        assert "CAND-002" in ids
        assert "CAND-003" in ids

    def test_verdicts_assigned(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()

        result = run_semi_automated_validation(
            repo,
            SAMPLE_EXPLOIT_PREP,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            skip_tools=True,
        )

        for v in result.validatedCandidates:
            assert v.verdict in ("prove-worthy", "investigate", "discard")


# ── Tenderly PoC Simulation ──────────────────────────────────────────────


class TestSimulateWithTenderly:
    _CREDS = {
        "TENDERLY_ACCESS_KEY": "key",
        "TENDERLY_ACCOUNT": "acct",
        "TENDERLY_PROJECT": "proj",
    }
    _SCOPE = {
        "chains": [{
            "chainId": 1,
            "addresses": {"target": "0x00000000000000000000000000000000000000ab"},
        }],
    }

    def test_payload_uses_real_calldata_not_0x(self, monkeypatch):
        # #1162 lock-in: the Tenderly simulation must send the candidate's real
        # exploit calldata as `input`, not a hardcoded "0x" no-op. Only then
        # does the returned tx.status ("success") reflect the actual exploit.
        for k, v in self._CREDS.items():
            monkeypatch.setenv(k, v)

        cand = _cand(scaffold="Exploit_CAND_001.t.sol")
        # The candidate carries concrete exploit calldata (attached by an
        # enhanced prep step / auditor); models.py stays untouched.
        cand.exploitCalldata = "0xdeadbeef"

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "transaction": {"status": True, "gas_used": 4242},
            "simulation": {"id": "sim-1"},
        }).encode()
        mock_response.__enter__ = lambda s: s
        mock_response.__exit__ = MagicMock(return_value=False)

        with patch(
            "urllib.request.urlopen", return_value=mock_response,
        ) as mock_urlopen:
            results = simulate_with_tenderly([cand], self._SCOPE)

        # The POSTed body carries the exploit calldata, never the "0x" no-op.
        req = mock_urlopen.call_args[0][0]
        body = json.loads(req.data)
        assert body["input"] == "0xdeadbeef"
        assert body["input"] != "0x"
        # success now reflects the real transaction status.
        assert results[0].success is True
        assert results[0].gasUsed == 4242

    def test_no_calldata_skipped_not_success(self, monkeypatch):
        # #1162 lock-in: with credentials present but NO exploit calldata, the
        # module must skip (success=False, no HTTP call) rather than POST a
        # no-op "0x" tx and report a hollow "success". This is the exact bug
        # path — a scaffold with no calldata previously fabricated success.
        for k, v in self._CREDS.items():
            monkeypatch.setenv(k, v)

        cand = _cand(scaffold="Exploit_CAND_001.t.sol")  # no exploitCalldata

        with patch("urllib.request.urlopen") as mock_urlopen:
            results = simulate_with_tenderly([cand], self._SCOPE)

        assert results[0].success is False
        assert results[0].simulationUrl == ""
        assert "calldata" in results[0].errorMessage.lower()
        # No no-op transaction was ever sent.
        mock_urlopen.assert_not_called()

    def test_bare_0x_treated_as_no_calldata(self, monkeypatch):
        # A bare "0x" carries no exploit payload — it is the no-op #1162
        # rejects, so it must degrade to skipped, not simulate.
        for k, v in self._CREDS.items():
            monkeypatch.setenv(k, v)

        cand = _cand(scaffold="Exploit_CAND_001.t.sol")
        cand.exploitCalldata = "0x"

        with patch("urllib.request.urlopen") as mock_urlopen:
            results = simulate_with_tenderly([cand], self._SCOPE)

        assert results[0].success is False
        mock_urlopen.assert_not_called()


class TestOneBuildAnswersForEveryScaffold:
    """#3438 — one `forge build` per candidate could not finish inside any MCP
    idle timeout, and a build that was *killed* demoted a valid finding."""

    FORGE_ERROR = """
Compiler run failed:
Error (2314): Expected identifier but got 'as'
 --> test-forge/audit-core-poc/Exploit_C_2.t.sol:4:9:
  |
4 | Refuted as an MEV/timing primitive
  |         ^^
Warning (2072): Unused local variable.
 --> test-forge/audit-core-poc/Exploit_C_1.t.sol:9:5:
"""

    def _setup(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        d = tmp_path / "poc"
        d.mkdir()
        s1, s2 = d / "Exploit_C_1.t.sol", d / "Exploit_C_2.t.sol"
        s1.write_text("// c1")
        s2.write_text("// c2")
        return repo, [_cand(id="C-1", scaffold=str(s1)),
                      _cand(id="C-2", scaffold=str(s2))]

    def _run(self, monkeypatch, repo, candidates, *, rc, out):
        class _Proc:
            returncode = rc
            stdout = out
            stderr = ""

        monkeypatch.setattr(mod, "which", lambda name: True)
        monkeypatch.setattr(
            mod, "run", lambda cmd, cwd, timeout=600, env=None: _Proc())
        return {r.candidateId: r
                for r in check_poc_compilation(candidates, repo, skip_tools=False)}

    def test_errors_are_attributed_to_the_file_solc_named(self, tmp_path,
                                                          monkeypatch):
        repo, candidates = self._setup(tmp_path)
        got = self._run(monkeypatch, repo, candidates, rc=1, out=self.FORGE_ERROR)
        assert got["C-2"].status == "failed"
        assert "Expected identifier" in got["C-2"].errors
        # C-1 is only named by a WARNING, which is not a compile failure — but
        # the batch did fail, so it has no verdict of its own either.
        assert got["C-1"].status == "unknown"

    def test_a_killed_build_is_unknown_not_failed(self, tmp_path, monkeypatch):
        # A 120s timeout under contention produced the ONLY `discard` on a
        # 100-candidate run, for a PoC that compiles and passes standalone.
        repo, candidates = self._setup(tmp_path)
        got = self._run(monkeypatch, repo, candidates, rc=1,
                        out="[runner] `forge` killed by signal 15")
        for r in got.values():
            assert r.status == "unknown"
            assert r.compiled is False
            assert "killed rather than failing" in r.errors

    def test_a_timeout_returncode_is_also_unknown(self, tmp_path, monkeypatch):
        repo, candidates = self._setup(tmp_path)
        got = self._run(monkeypatch, repo, candidates, rc=124, out="")
        assert {r.status for r in got.values()} == {"unknown"}

    def test_an_unmeasured_compile_does_not_discard_a_candidate(self):
        # An absent signal must not read as a negative one.
        cand = _cand(id="C-9", classification="", scaffold="")
        cand.privilegeFlag = "unknown"
        comp = CompilationResult(candidateId="C-9", compiled=False,
                                 status="unknown", errors="killed")
        [v] = triage_candidates([cand], [], [comp], [])
        assert v.verdict != "discard"
        assert "unmeasured rather than negative" in v.notes

    def test_a_real_compile_failure_still_counts_against_it(self):
        cand = _cand(id="C-9", classification="", scaffold="")
        cand.privilegeFlag = "unknown"
        comp = CompilationResult(candidateId="C-9", compiled=False,
                                 status="failed", errors="Error (2314)")
        [v] = triage_candidates([cand], [], [comp], [])
        assert v.verdict == "discard"


class TestThePocRunsInItsOwnFoundryProject:
    """#3759 — forge ran with ``cwd=repo`` whatever project the PoC lived in.

    A hand-authored PoC bound with ``--poc-path`` routinely sits in a separate
    harness (the target repo was a whitepaper repo, not a Foundry project), and
    forge takes its project from the working directory. All 30 bound, green
    PoCs came back ``failing`` / ``testsExecuted: 0`` with "the PoC does not
    reproduce as written" — 30 refutations manufactured by a wrong directory.
    """

    GREEN = ("Ran 1 test for test/poc/F008.t.sol:PocTest\n"
             "[PASS] test_F008_Pin() (gas: 11513)\n"
             "Suite result: ok. 1 passed; 0 failed; 0 skipped\n")
    RED = ("Ran 1 test for test/poc/F008.t.sol:PocTest\n"
           "[FAIL] test_F008_Pin() (gas: 11513)\n"
           "Suite result: FAILED. 0 passed; 1 failed; 0 skipped\n")

    @staticmethod
    def _harness(tmp_path: Path) -> Path:
        """A Foundry project OUTSIDE the target repo, with a bridge profile."""
        harness = tmp_path / "harness"
        (harness / "test" / "poc").mkdir(parents=True)
        (harness / "test-bridge").mkdir(parents=True)
        (harness / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\ntest = "test"\n\n'
            '[profile.bridge]\nsrc = "src"\ntest = "test-bridge"\n'
        )
        (harness / "test" / "poc" / "F008.t.sol").write_text(
            "contract PocTest { function test_F008_Pin() public {} }")
        (harness / "test-bridge" / "BridgeBurn.t.sol").write_text(
            "contract BridgeTest { function test_Burn() public {} }")
        return harness

    def _run(self, monkeypatch, repo, poc, output):
        calls: list[dict] = []

        class _Proc:
            returncode = 0 if output is self.GREEN else 1
            stdout = output
            stderr = ""

        def _fake_run(cmd, cwd, timeout=600, env=None, **kw):
            calls.append({"cmd": list(cmd), "cwd": Path(cwd),
                          "env": dict(env or {})})
            return _Proc()

        monkeypatch.setattr(mod, "which", lambda name: True)
        monkeypatch.setattr(mod, "run", _fake_run)
        # The gates have their own suite, against a real compiler.
        monkeypatch.setattr(poc_gate, "run_gates",
                            lambda *a, **k: {"lint": poc_gate.GateResult("pass")})
        runs = mod.run_poc_tests(
            [ExploitCandidate(id="CAND-001", pocPath=str(poc))],
            repo, skip_tools=False)
        return runs, calls

    def test_forge_runs_from_the_pocs_own_project_root(self, tmp_path,
                                                       monkeypatch):
        repo = tmp_path / "white-paper"
        repo.mkdir()
        harness = self._harness(tmp_path)
        poc = harness / "test" / "poc" / "F008.t.sol"
        runs, calls = self._run(monkeypatch, repo, poc, self.GREEN)
        assert calls[0]["cwd"] == harness, "forge must run from the PoC's root"
        # The path on the command line is relative to that root, which is the
        # form a reader can paste under the recorded `cd`.
        assert "test/poc/F008.t.sol" in calls[0]["cmd"]
        assert runs[0].status == "passing"
        assert runs[0].testsExecuted == 1
        assert str(harness) in runs[0].command

    def test_a_profile_test_dir_sets_foundry_profile(self, tmp_path,
                                                     monkeypatch):
        """`[profile.bridge] test = "test-bridge"`: the default profile does
        not collect that directory, so the run executes 0 tests without it."""
        repo = tmp_path / "white-paper"
        repo.mkdir()
        harness = self._harness(tmp_path)
        poc = harness / "test-bridge" / "BridgeBurn.t.sol"
        runs, calls = self._run(monkeypatch, repo, poc, self.GREEN)
        assert calls[0]["env"].get("FOUNDRY_PROFILE") == "bridge"
        assert "FOUNDRY_PROFILE=bridge" in runs[0].command
        assert runs[0].status == "passing"

    def test_a_poc_under_the_default_test_dir_needs_no_profile(self, tmp_path,
                                                               monkeypatch):
        repo = tmp_path / "white-paper"
        repo.mkdir()
        harness = self._harness(tmp_path)
        poc = harness / "test" / "poc" / "F008.t.sol"
        _runs, calls = self._run(monkeypatch, repo, poc, self.GREEN)
        assert "FOUNDRY_PROFILE" not in calls[0]["env"]

    def test_no_foundry_project_is_unmeasured_never_failing(self, tmp_path,
                                                            monkeypatch):
        """A PoC forge was never given a project for has NO verdict. Reporting
        it as "does not reproduce" is the refutation this defect invented."""
        repo = tmp_path / "white-paper"
        repo.mkdir()
        orphan = tmp_path / "orphan"
        orphan.mkdir()
        poc = orphan / "Loose.t.sol"
        poc.write_text("contract T { function test_A() public {} }")
        runs, calls = self._run(monkeypatch, repo, poc, self.GREEN)
        assert calls == [], "forge must not be run without a project"
        assert runs[0].status == "unknown"
        assert "reproduce" not in runs[0].notes
        assert "no Foundry project" in runs[0].notes

    def test_a_genuinely_failing_poc_is_still_failing(self, tmp_path,
                                                      monkeypatch):
        """The fix is about the working directory, not about the verdict: a
        red suite in the right project stays red."""
        repo = tmp_path / "white-paper"
        repo.mkdir()
        harness = self._harness(tmp_path)
        poc = harness / "test" / "poc" / "F008.t.sol"
        runs, _calls = self._run(monkeypatch, repo, poc, self.RED)
        assert runs[0].status == "failing"

    def test_the_compile_check_builds_the_pocs_project_too(self, tmp_path,
                                                           monkeypatch):
        """The same shape, implemented twice: 6B.2 passed `--root repo`, so it
        built the TARGET and attributed its diagnostics to a scaffold solc
        never opened."""
        repo = tmp_path / "white-paper"
        repo.mkdir()
        harness = self._harness(tmp_path)
        poc = harness / "test-bridge" / "BridgeBurn.t.sol"
        calls: list[dict] = []

        class _Proc:
            returncode = 0
            stdout = "Compiler run successful!"
            stderr = ""

        def _fake_run(cmd, cwd, timeout=600, env=None, **kw):
            calls.append({"cmd": list(cmd), "cwd": Path(cwd),
                          "env": dict(env or {})})
            return _Proc()

        monkeypatch.setattr(mod, "which", lambda name: True)
        monkeypatch.setattr(mod, "run", _fake_run)
        results = check_poc_compilation(
            [ExploitCandidate(id="CAND-014", pocPath=str(poc))],
            repo, skip_tools=False)
        assert calls[0]["cwd"] == harness
        assert calls[0]["cmd"][calls[0]["cmd"].index("--root") + 1] == str(harness)
        assert calls[0]["env"].get("FOUNDRY_PROFILE") == "bridge"
        assert results[0].status == "compiled"


class TestFoundryProjectResolution:
    """#3759 — the pure halves, so the resolution is pinned without forge."""

    def test_the_nearest_ancestor_with_a_foundry_toml_wins(self, tmp_path):
        outer = tmp_path / "outer"
        inner = outer / "packages" / "harness"
        (inner / "test").mkdir(parents=True)
        (outer / "foundry.toml").write_text('[profile.default]\n')
        (inner / "foundry.toml").write_text('[profile.default]\n')
        poc = inner / "test" / "A.t.sol"
        poc.write_text("// poc")
        assert mod.foundry_project_root(poc) == inner

    def test_no_ancestor_project_is_none(self, tmp_path):
        poc = tmp_path / "A.t.sol"
        poc.write_text("// poc")
        assert mod.foundry_project_root(poc) is None

    def test_the_default_profile_is_preferred_when_it_collects_the_path(
            self, tmp_path):
        """`[profile.poc] test = "test/poc"` also matches, but the default
        already collects it and needs no environment."""
        (tmp_path / "test" / "poc").mkdir(parents=True)
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\ntest = "test"\n\n'
            '[profile.poc]\ntest = "test/poc"\n'
        )
        poc = tmp_path / "test" / "poc" / "A.t.sol"
        poc.write_text("// poc")
        assert mod.foundry_profile_for(tmp_path, poc) == ""

    def test_a_malformed_foundry_toml_yields_the_default_profile(self, tmp_path):
        (tmp_path / "test").mkdir()
        (tmp_path / "foundry.toml").write_text("[profile.default\nnot toml")
        poc = tmp_path / "test" / "A.t.sol"
        poc.write_text("// poc")
        assert mod.foundry_profile_for(tmp_path, poc) == ""


class TestAttributeBuildErrors:
    def test_only_errors_are_attributed(self):
        got = attribute_build_errors(
            TestOneBuildAnswersForEveryScaffold.FORGE_ERROR,
            {"Exploit_C_1.t.sol", "Exploit_C_2.t.sol"})
        assert set(got) == {"Exploit_C_2.t.sol"}

    def test_a_clean_output_attributes_nothing(self):
        assert attribute_build_errors("Compiler run successful", {"A.t.sol"}) == {}

    def test_malformed_input_does_not_crash(self):
        assert attribute_build_errors("", set()) == {}
        assert attribute_build_errors(None, {"A.sol"}) == {}


class TestPartialArtifactSurvivesAnInterruptedRun:
    """#3438 — nothing reached disk until the whole phase finished."""

    def test_the_artifact_exists_after_the_compile_step(self, tmp_path,
                                                        monkeypatch):
        monkeypatch.setattr(mod, "which", lambda name: False)
        prep = {"candidates": [{"id": "CAND-001", "title": "t",
                                "privilegeFlag": "untrusted"}]}
        out = tmp_path / "p6"
        # Make 6B.6 blow up AFTER the checkpoint, the way an abort would.
        monkeypatch.setattr(
            mod, "simulate_with_tenderly",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("aborted")))
        with pytest.raises(RuntimeError):
            run_semi_automated_validation(
                tmp_path, prep, {}, {}, output_dir=out, skip_tools=True)
        written = json.loads((out / "exploit-validation.json").read_text())
        assert written["validatedCandidates"], "completed rows must survive"
        assert written["compilationResults"]
