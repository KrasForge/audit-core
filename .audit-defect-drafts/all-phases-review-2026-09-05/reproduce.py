"""Read-only framework probes. All generated target artifacts live in temporary directories."""
import json
import tempfile
from dataclasses import asdict
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch
from audit_core.artifact_provenance import begin_run, end_run, observe_read, stale_receipts, load_receipts
from audit_core.artifact_io import atomic_write_text
from audit_core.phases.p3_automated_triage._sa_merge import merge_runs
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p6_exploit_development.economic_modeling import calculate_attack_profitability
from audit_core.phases.p9_remediation.automated_remediation import reexecute_poc
from audit_core.phases.p0_scoping.sbom_ingestion import detect_compiler
from audit_core.phase_inputs import PHASE_INPUTS, check_preconditions
from audit_core.mcp_server import _load_json_file

results = {}
with tempfile.TemporaryDirectory(prefix='all-phase-review-') as tmp:
    root = Path(tmp)
    repo = root / 'target'
    (repo / 'src').mkdir(parents=True)
    for name in ('Included', 'Excluded'):
        (repo / 'src' / f'{name}.sol').write_text(f'pragma solidity ^0.8.20; contract {name} {{}}')
    scope = {'inScope': ['src/Included.sol'], 'outOfScope': ['src/Excluded.sol']}
    results['scope_enumeration'] = {'scope': scope, 'actual': [p for p, _ in gather_sources(repo, scope)], 'expected': ['src/Included.sol']}
    output = root / 'output'
    artifact = output / 'p3_automated_triage' / 'static-analysis.json'
    artifact.parent.mkdir(parents=True)
    inputs = [root / 'input-a.json', root / 'input-b.json']
    for p in inputs:
        p.write_text('{}')
    begin_run('producer-a')
    observe_read(inputs[0], inputs[0].read_text())
    atomic_write_text(artifact, json.dumps({'runs': [{'tool': 'a', 'status': 'ok'}]}))
    end_run()
    begin_run('producer-b')
    existing = _load_json_file(artifact)
    observe_read(inputs[1], inputs[1].read_text())
    atomic_write_text(artifact, json.dumps({'runs': merge_runs(existing['runs'], [{'tool': 'b', 'status': 'ok'}])}))
    end_run()
    inputs[0].write_text('{"changed":true}')
    results['merged_provenance'] = {'retained_tools': [r['tool'] for r in json.loads(artifact.read_text())['runs']], 'remaining_input_names': [Path(p).name for p in next(iter(load_receipts(output).values()))['inputs']], 'actual_stale': stale_receipts(output), 'expected_stale': 'static-analysis.json: retained producer-a row has changed input'}
    inputs[1].write_text('{"changed":true}')
    results['merged_provenance']['control_new_input_detected'] = bool(stale_receipts(output))
    key = next(k for k, s in PHASE_INPUTS.items() if s.gate == 'refuse' and s.required_singles())
    gate_root = root / 'gate'
    for a in PHASE_INPUTS[key].artifacts:
        p = gate_root / a.phase_dir / a.filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{}')
    a = PHASE_INPUTS[key].required_singles()[0]
    bad = gate_root / a.phase_dir / a.filename
    bad.write_text('{ invalid')
    results['malformed_gate'] = {'key': key, 'bad_input': a.filename, 'actual_mcp_gate_ok': check_preconditions(key, gate_root, reader=_load_json_file).ok(), 'control_strict_reader_ok': check_preconditions(key, gate_root, reader=lambda p: json.loads(p.read_text())).ok()}
    chains = [{'chainId': 1, 'name': 'ethereum', 'gasPrice': '100 gwei', 'nativeCurrency': 'ETH', 'nativeTokenPriceUsd': 3000}, {'chainId': 43114, 'name': 'avalanche', 'gasPrice': '1 gwei', 'nativeCurrency': 'AVAX', 'nativeTokenPriceUsd': 20}]
    prep = {'candidates': [{'id': 'CAND-1', 'chainId': 43114, 'gasUsed': 1000000, 'suggestedClassification': 'theft', 'privilegeFlag': 'untrusted'}]}
    costs = []
    for ordered in (chains, list(reversed(chains))):
        report = asdict(calculate_attack_profitability(prep, {}, {'chains': ordered}, live_prices={}))
        costs.append(report)
    results['chain_gas'] = {'forward': costs[0], 'reversed': costs[1], 'expected_avax_gas_usd': 0.02}
    cases = [(137, '', 'Killed'), (-11, '', ''), (1, '', ''), (1, '', 'compilation failed'), (124, '', 'timeout')]
    results['poc_exit'] = []
    for rc, stdout, stderr in cases:
        with patch('audit_core.phases.p9_remediation.automated_remediation.which', return_value='/bin/forge'), patch('audit_core.phases.p9_remediation.automated_remediation.run', return_value=CompletedProcess(['forge'], rc, stdout, stderr)):
            actual = reexecute_poc(repo, {'command': 'forge test --match-test testExploit'})
        results['poc_exit'].append({'returncode': rc, 'stdout': stdout, 'stderr': stderr, 'actual': actual, 'expected': 'not-runnable'})
    (repo / 'src' / 'Excluded.sol').unlink()
    (repo / 'src' / 'Included.sol').write_text('pragma solidity 0.8.20 || 0.8.21; contract Included {}')
    results['compiler_range'] = {'pragma': '0.8.20 || 0.8.21', 'actual_version_and_pinned': detect_compiler(repo), 'expected_pinned': False}
from audit_core.phases.p9_remediation.manual_remediation import derive_statuses
from audit_core.models import RemediationReview
fix = {'findingId': 'F-1', 'status': 'fix-identified', 'rootCauseAddressed': True,
       'pocResult': 'not-runnable', 'regressionResult': 'not-run'}
results['unverified_fix_accepted'] = {'input': fix, 'actual': [asdict(s) for s in derive_statuses({'fixes': [fix]}, RemediationReview())], 'expected': 'unverified; no automatic accept'}
print(json.dumps(results, indent=2))
