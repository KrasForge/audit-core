"""Regression cases from the 2026-09-05 cross-phase review."""
import json

import pytest

from audit_core.artifact_io import atomic_write_text
from audit_core.artifact_provenance import begin_run, end_run, observe_read, stale_receipts
from audit_core.models import RemediationReview
from audit_core.phase_inputs import check_preconditions, get_spec
from audit_core.phases.p0_scoping.sbom_ingestion import detect_compiler
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p6_exploit_development.economic_modeling import (
    calculate_attack_profitability,
)
from audit_core.phases.p9_remediation.automated_remediation import classify_poc_result
from audit_core.phases.p9_remediation.manual_remediation import derive_statuses


@pytest.mark.parametrize('raw', ['{broken', '[]', 'null', '"scope"'])
@pytest.mark.parametrize('entrypoint', ['cli', 'mcp'])
def test_required_gate_rejects_invalid_payload(tmp_path, raw, entrypoint):
    from audit_core.cli import _load_json
    from audit_core.mcp_server import _load_json_file
    spec = get_spec('report_write')
    for art in spec.artifacts:
        p = tmp_path / art.phase_dir / art.filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{}')
    required = spec.required_singles()[0]
    p = tmp_path / required.phase_dir / required.filename
    p.write_text(raw)
    reader = _load_json_file if entrypoint == 'mcp' else lambda p: _load_json(None, p, None, p.name)
    assert not check_preconditions('report_write', tmp_path, reader=reader).ok()
    p.write_text('{}')
    assert check_preconditions('report_write', tmp_path, reader=reader).ok()


@pytest.mark.parametrize('rc,output,expected', [
    (137, 'Killed', 'not-runnable'), (-11, '', 'not-runnable'),
    (1, '', 'not-runnable'), (0, 'No tests found', 'not-runnable'),
    (1, '[FAIL: assertion failed] testExploit() (gas: 100)', 'exploit-neutralised'),
    (0, '[PASS] testExploit() (gas: 100)', 'exploit-still-works'),
    (1, '[FAIL: assertion failed] testOther() (gas: 100)', 'not-runnable'),
    (137, '[FAIL: assertion failed] testExploit() (gas: 100)', 'not-runnable'),
    (1, '[FAIL: assertion failed] testExploit()\ncompilation failed', 'not-runnable'),
])
def test_poc_requires_target_test_evidence(rc, output, expected):
    assert classify_poc_result(['forge', 'test', '--match-test', '^testExploit$'], rc, output, '') == expected


def test_poc_json_evidence():
    raw = json.dumps({'test/Exploit.t.sol:Exploit': {'test_results': {'testExploit()': {'status': 'Failure'}}}})
    assert classify_poc_result(['forge', 'test', '--json'], 1, raw, '') == 'exploit-neutralised'


@pytest.mark.parametrize('poc,regression', [('not-runnable', 'not-run'), ('exploit-neutralised', 'not-run'), ('', 'pass')])
def test_unverified_fix_is_not_accepted(poc, regression):
    fixes = {'fixes': [{'findingId': 'F-1', 'status': 'fix-identified', 'rootCauseAddressed': True,
                        'pocResult': poc, 'regressionResult': regression}]}
    result = derive_statuses(fixes, RemediationReview())[0]
    assert result.status == 'unverified'
    assert result.verdict != 'accept'
    assert result.note
    manual = derive_statuses(fixes, RemediationReview(), {'F-1': {'status': 'fixed', 'verdict': 'accept'}})[0]
    assert manual.verdict == 'accept'


def test_verified_fix_can_be_accepted():
    fixes = {'fixes': [{'findingId': 'F-1', 'status': 'fix-identified', 'rootCauseAddressed': True,
                        'pocResult': 'exploit-neutralised', 'regressionResult': 'pass'}]}
    assert derive_statuses(fixes, RemediationReview())[0].verdict == 'accept'


def test_merge_preserves_conflicting_old_hash_and_full_rebuild_clears_it(tmp_path):
    source = tmp_path / 'input.json'
    source.write_text('{}')
    output = tmp_path / 'p3_automated_triage' / 'static-analysis.json'
    output.parent.mkdir()
    try:
        begin_run('a')
        observe_read(source, source.read_text())
        atomic_write_text(output, '{"runs":["a"]}')
        end_run()
        source.write_text('{"changed":true}')
        begin_run('b')
        observe_read(output, output.read_text())
        observe_read(source, source.read_text())
        atomic_write_text(output, '{"runs":["a","b"]}')
        end_run()
        assert 'p3_automated_triage/static-analysis.json' in stale_receipts(tmp_path)
        begin_run('full-rebuild')
        observe_read(source, source.read_text())
        atomic_write_text(output, '{"runs":["rebuilt"]}')
        end_run()
        assert not stale_receipts(tmp_path)
    finally:
        end_run()


@pytest.mark.parametrize('autoload', [False, True])
def test_shared_corpus_honors_scope(tmp_path, autoload):
    repo = tmp_path / 'repo'
    (repo / 'src').mkdir(parents=True)
    for name in ('Included', 'Excluded'):
        (repo / 'src' / f'{name}.sol').write_text(f'contract {name} {{}}')
    scope = {'inScope': ['src/Included.sol'], 'outOfScope': ['src/Excluded.sol']}
    if autoload:
        output = tmp_path / 'repo-audit-output' / 'p0_scoping'
        output.mkdir(parents=True)
        (output / 'scope.json').write_text(json.dumps(scope))
    assert [p for p, _ in gather_sources(repo, None if autoload else scope)] == ['src/Included.sol']


def test_multichain_candidate_price_is_order_independent():
    chains = [{'chainId': 1, 'gasPrice': '100 gwei', 'nativeTokenPriceUsd': 3000},
              {'chainId': 43114, 'gasPrice': '1 gwei', 'nativeTokenPriceUsd': 20}]
    prep = {'candidates': [{'id': 'C-1', 'chainId': 43114, 'gasUsed': 1000000}]}
    for order in (chains, chains[::-1]):
        row = calculate_attack_profitability(prep, {}, {'chains': order}).results[0]
        assert row.costs.gasCostUsd == '$0.02'


def test_unattributed_live_gas_cannot_price_another_chain():
    from audit_core.phases.p6_exploit_development.economic_modeling import _candidate_gas_price
    scope = {'chains': [{'chainId': 1}, {'chainId': 43114}]}
    live = {'gas_source': 'etherscan', 'gas_price_gwei': 12345}
    price, source = _candidate_gas_price(scope, {'chainId': 43114}, live)
    assert price != 12345 and source != 'etherscan'
    assert _candidate_gas_price(scope, {}, live)[0] is None


@pytest.mark.parametrize('spec,pinned', [('0.8.20 || 0.8.21', False), ('0.8.20 - 0.8.25', False),
                                       ('>=0.8.20 <0.9.0', False), ('^0.8.20', False),
                                       ('0.8.20', True), ('=0.8.20', True)])
@pytest.mark.parametrize('origin', ['pragma', 'config'])
def test_compiler_pin_means_exact_version(tmp_path, spec, pinned, origin):
    if origin == 'config':
        (tmp_path / 'foundry.toml').write_text(f'[profile.default]\nsolc_version = "{spec}"\n')
    else:
        (tmp_path / 'src').mkdir()
        (tmp_path / 'src' / 'Vault.sol').write_text(f'pragma solidity {spec}; contract Vault {{}}')
    assert detect_compiler(tmp_path)[1] is pinned


def test_merge_of_unreceipted_artifact_stays_unverified(tmp_path):
    output = tmp_path / 'p3_automated_triage' / 'static-analysis.json'
    output.parent.mkdir()
    output.write_text('{"runs":["legacy"]}')
    try:
        begin_run('append')
        observe_read(output, output.read_text())
        atomic_write_text(output, '{"runs":["legacy","new"]}')
        end_run()
        assert 'p3_automated_triage/static-analysis.json' in stale_receipts(tmp_path)
    finally:
        end_run()


def test_same_named_poc_in_two_suites_cannot_hide_a_passing_exploit():
    raw = json.dumps({
        'A': {'test_results': {'testExploit()': {'status': 'Success'}}},
        'B': {'test_results': {'testExploit()': {'status': 'Failure'}}},
    })
    assert classify_poc_result(['forge', 'test', '--match-test', 'testExploit'], 1, raw, '') == 'not-runnable'


def test_scope_can_name_directory_outside_standard_roots(tmp_path):
    (tmp_path / 'src').mkdir()
    (tmp_path / 'src' / 'Outside.sol').write_text('contract Outside {}')
    (tmp_path / 'protocol').mkdir()
    (tmp_path / 'protocol' / 'Inside.sol').write_text('contract Inside {}')
    assert [p for p, _ in gather_sources(tmp_path, {'inScope': ['protocol/']})] == ['protocol/Inside.sol']


@pytest.mark.parametrize('output,expected', [('', 'not-run'), ('No tests found', 'not-run'),
                                           ('Ran 1 test for test/A.t.sol:A\n[PASS] testA()', 'pass')])
def test_regression_suite_requires_execution(tmp_path, output, expected):
    from subprocess import CompletedProcess
    from unittest.mock import patch

    from audit_core.phases.p9_remediation.automated_remediation import _run_regression_suite
    (tmp_path / 'foundry.toml').write_text('[profile.default]\n')
    with patch('audit_core.phases.p9_remediation.automated_remediation.which', return_value='forge'), patch(
        'audit_core.phases.p9_remediation.automated_remediation.run',
        return_value=CompletedProcess(['forge'], 0, output, ''),
    ):
        assert _run_regression_suite(tmp_path) == expected


def test_live_gas_in_scientific_notation_preserves_magnitude():
    from audit_core.phases.p6_exploit_development.economic_modeling import _candidate_gas_price
    price, source = _candidate_gas_price({'chains': [{'chainId': 1}]}, {},
                                         {'gas_source': 'etherscan', 'gas_price_gwei': 1e-5})
    assert price == pytest.approx(1e-5)
    assert source == 'etherscan'


def test_same_run_repeated_write_does_not_invalidate_its_own_merge(tmp_path):
    source = tmp_path / 'source.json'
    source.write_text('{}')
    output = tmp_path / 'p3_automated_triage' / 'static-analysis.json'
    output.parent.mkdir()
    try:
        begin_run('initial')
        observe_read(source, source.read_text())
        atomic_write_text(output, '{"runs":["a"]}')
        end_run()
        begin_run('merge')
        observe_read(output, output.read_text())
        atomic_write_text(output, '{"runs":["a","b"]}')
        # A phase shell and CLI emitter can both write within one invocation.
        atomic_write_text(output, '{"runs":["a","b"],"notes":"complete"}')
        end_run()
        assert not stale_receipts(tmp_path)
        source.write_text('{"changed":true}')
        assert 'p3_automated_triage/static-analysis.json' in stale_receipts(tmp_path)
    finally:
        end_run()
