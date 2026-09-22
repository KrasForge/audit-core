"""Evidence joins, bundle integrity and genuine before/after Foundry execution."""
import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.evidence import explain_finding, explain_records
from audit_core.replay import (
    bundle_poc,
    compare_outcomes,
    replay,
    verify_bundle,
    verify_fix,
)
from audit_core.replay import (
    test_outcome as classify_test,
)


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args], text=True).strip()


def project(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    git(repo, 'init', '-q')
    git(repo, 'config', 'user.email', 'test@example.invalid')
    git(repo, 'config', 'user.name', 'Test')
    (repo / 'src').mkdir()
    (repo / 'test').mkdir()
    (repo / 'foundry.toml').write_text('[profile.default]\nsolc_version = "0.8.20"\n')
    (repo / 'src/Vault.sol').write_text('''pragma solidity 0.8.20;
contract Vault {
    uint256 public balance = 10;
    function withdraw(uint256 amount) public {
        unchecked { balance -= amount; }
    }
}
''')
    (repo / 'test/Exploit.t.sol').write_text('''pragma solidity 0.8.20;
import "../src/Vault.sol";
contract ExploitTest {
    function testExploit() public {
        Vault v = new Vault();
        v.withdraw(20);
        require(v.balance() > 10, "no exploit");
    }
    function testLegitimate() public {
        Vault v = new Vault();
        v.withdraw(5);
        require(v.balance() == 5, "legitimate withdrawal broken");
    }
}
''')
    git(repo, 'add', '.')
    git(repo, 'commit', '-qm', 'vulnerable')
    return repo


def export(repo, dest):
    return bundle_poc(repo, dest, 'F-1', 'test/Exploit.t.sol', 'testExploit',
                      regression_test='testLegitimate')


def test_evidence_identity_join_and_conflict():
    docs = {
        'p4/findings.json': {'findings': [{'id': 'F-1', 'file': 'src/Vault.sol', 'line': 3}]},
        'p6/validated.json': {'findings': [{'id': 'CAND-1', 'sourceId': 'F-1', 'poc': {'command': 'forge test'}}]},
        'p8/report.json': {'findings': [{'id': 'H-1', 'sourceId': 'CAND-1'}]},
    }
    result = explain_records('H-1', docs, {}, {})
    assert result['aliases'] == ['CAND-1', 'F-1', 'H-1']
    assert len(result['evidence']) == 3
    assert all(row['freshness'] == 'unverified' for row in result['evidence'])
    docs['p7/old.json'] = {'findings': [{'id': 'CAND-1', 'sourceId': 'F-other'}]}
    result = explain_records('F-1', docs, {}, {})
    assert any(i['kind'] == 'identity-conflict' for i in result['issues'])


def test_explorer_records_missing_and_invalid_inputs(tmp_path):
    p = tmp_path / 'p4_manual_review'
    p.mkdir()
    (p / 'findings.json').write_text('{ broken')
    result = explain_finding(tmp_path, 'F-1')
    assert result['status'] == 'not-found'
    assert any(i['kind'] == 'unreadable-artifact' for i in result['issues'])


def test_explorer_uses_receipts(tmp_path):
    from audit_core.artifact_io import atomic_write_text
    from audit_core.artifact_provenance import begin_run, end_run, observe_read
    source = tmp_path / 'source.sol'
    source.write_text('contract A {}')
    artifact = tmp_path / 'p4_manual_review' / 'findings.json'
    artifact.parent.mkdir()
    begin_run('review')
    try:
        observe_read(source, source.read_text())
        atomic_write_text(artifact, json.dumps({'findings': [{'id': 'F-1', 'pocResult': 'not-runnable'}]}))
    finally:
        end_run()
    result = explain_finding(tmp_path, 'F-1')
    assert result['evidence'][0]['freshness'] == 'recorded'
    source.write_text('contract B {}')
    result = explain_finding(tmp_path, 'F-1')
    assert result['evidence'][0]['freshness'] == 'stale'


@pytest.mark.parametrize('before,after,rb,ra,expected', [
    ('passed', 'failed', 'passed', 'passed', 'verified'),
    ('failed', 'failed', 'passed', 'passed', 'unverified'),
    ('passed', 'passed', 'passed', 'passed', 'exploit-still-works'),
    ('passed', 'failed', 'passed', 'failed', 'regression'),
    ('passed', 'unverified', 'passed', 'passed', 'unverified'),
    ('passed', 'failed', 'unverified', 'passed', 'unverified'),
])
def test_comparison_requires_all_controls(before, after, rb, ra, expected):
    assert compare_outcomes(*({'status': s} for s in (before, after, rb, ra))) == expected


def test_unrelated_or_killed_test_cannot_verify():
    raw = json.dumps({'test/Other.t.sol:X': {'test_results': {'testExploit()': {'status': 'Failure'}}}})
    assert classify_test(raw, 1, 'test/Exploit.t.sol', 'testExploit')['status'] == 'unverified'
    assert classify_test(raw, 137, 'test/Other.t.sol', 'testExploit')['status'] == 'unverified'
    assert classify_test('{}', 0, 'test/Exploit.t.sol', 'testExploit')['status'] == 'unverified'


def test_bundle_pins_commit_and_rejects_tampering(tmp_path):
    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    with patch('audit_core.replay._tool_version', return_value='forge-test'):
        export(repo, bundle)
    manifest = verify_bundle(bundle)
    assert manifest['commit'] == git(repo, 'rev-parse', 'HEAD')
    assert manifest['compiler'] == '0.8.20'
    # Dirty working-tree edits must not enter a committed snapshot.
    (repo / 'src/Vault.sol').write_text('dirty')
    assert 'contract Vault' in (bundle / 'project/src/Vault.sol').read_text()
    (bundle / 'project/src/Vault.sol').write_text('tampered')
    with pytest.raises(ValueError, match='mismatch'):
        verify_bundle(bundle)


def test_bundle_refuses_extra_files_and_links(tmp_path):
    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    with patch('audit_core.replay._tool_version', return_value='forge-test'):
        export(repo, bundle)
    (bundle / 'project/extra.sol').write_text('extra')
    with pytest.raises(ValueError, match='unrecorded'):
        verify_bundle(bundle)
    (bundle / 'project/extra.sol').unlink()
    p = bundle / 'project/src/Vault.sol'
    p.unlink()
    p.symlink_to(repo / 'src/Vault.sol')
    with pytest.raises(ValueError, match='unsafe'):
        verify_bundle(bundle)


def test_version_mismatch_does_not_execute(tmp_path):
    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    with patch('audit_core.replay._tool_version', return_value='old'):
        export(repo, bundle)
    with patch('audit_core.replay._tool_version', return_value='new'), patch('audit_core.replay._execute') as execute:
        assert replay(bundle)['status'] == 'unverified'
        execute.assert_not_called()


def test_cli_mcp_surface():
    from audit_core.cli import build_parser
    from audit_core.mcp_server import _ALL_TOOLS
    parser = build_parser()
    for cli, mcp, argv in [
        ('explain-finding', 'explain_finding', ['F-1', '--output-dir', '/tmp/output']),
        ('bundle-poc', 'bundle_poc', ['/tmp/repo', '/tmp/bundle', '--finding-id', 'F-1', '--test-path', 'test/P.t.sol', '--test-name', 'testP']),
        ('replay', 'replay', ['/tmp/bundle']),
        ('verify-fix', 'verify_fix', ['/tmp/bundle', '--repo', '/tmp/repo', '--fixed-revision', 'HEAD']),
    ]:
        assert parser.parse_args([cli, *argv]).func
        assert mcp in _ALL_TOOLS


@pytest.mark.skipif(not shutil.which('forge') or not (Path.home() / '.svm/0.8.20/solc-0.8.20').exists(),
                    reason='real Forge and cached solc 0.8.20 required')
def test_real_forge_replay_and_fix_comparison(tmp_path):
    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    export(repo, bundle)
    original = git(repo, 'rev-parse', 'HEAD')
    assert replay(bundle)['status'] == 'reproduced'
    source = repo / 'src/Vault.sol'
    source.write_text(source.read_text().replace('unchecked {', 'require(amount <= balance, "insufficient"); unchecked {'))
    # A patch that rewrites the PoC cannot weaken the captured test.
    (repo / 'test/Exploit.t.sol').write_text('pragma solidity 0.8.20; contract Fake {}')
    git(repo, 'add', '.')
    git(repo, 'commit', '-qm', 'fix')
    result = verify_fix(bundle, repo, 'HEAD', output=tmp_path / 'comparison.json')
    assert result['status'] == 'verified', result
    assert result['beforeCommit'] == original
    assert result['afterCommit'] == git(repo, 'rev-parse', 'HEAD')
    assert git(repo, 'status', '--porcelain') == ''
    assert not (bundle / 'project/out').exists()


@pytest.mark.parametrize('field,value', [('compiler', '/tmp/evil'), ('seed', True),
                                       ('chainId', 1), ('forkBlock', -1),
                                       ('expectedOutcome', 'anything')])
def test_manifest_contract_rejects_invalid_execution_settings(tmp_path, field, value):
    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    with patch('audit_core.replay._tool_version', return_value='forge-test'):
        export(repo, bundle)
    path = bundle / 'replay-bundle.json'
    manifest = json.loads(path.read_text())
    manifest[field] = value
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        verify_bundle(bundle)


def test_submodule_contents_are_captured_at_parent_pin(tmp_path):
    repo = project(tmp_path)
    dep = tmp_path / 'dependency'
    dep.mkdir()
    git(dep, 'init', '-q')
    git(dep, 'config', 'user.email', 'test@example.invalid')
    git(dep, 'config', 'user.name', 'Test')
    (dep / 'Helper.sol').write_text('pragma solidity 0.8.20; contract Helper {}')
    git(dep, 'add', '.')
    git(dep, 'commit', '-qm', 'dependency')
    git(repo, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', str(dep), 'lib/helper')
    git(repo, 'commit', '-qam', 'pin dependency')
    # Dirty dependency content must not replace the recorded gitlink revision.
    (repo / 'lib/helper/Helper.sol').write_text('dirty')
    bundle = tmp_path / 'bundle'
    with patch('audit_core.replay._tool_version', return_value='forge-test'):
        export(repo, bundle)
    assert 'contract Helper' in (bundle / 'project/lib/helper/Helper.sol').read_text()


def test_missing_rpc_is_explicitly_unverified(tmp_path):
    from audit_core.replay import _execute
    manifest = {'compiler': '0.8.20', 'testPath': 'test/X.t.sol', 'seed': 1,
                'chainId': 1, 'forkBlock': 100}
    with patch('audit_core.replay.run') as execute:
        result = _execute(tmp_path, manifest, 'testExploit', '', 30)
        assert result['status'] == 'unverified'
        execute.assert_not_called()


@pytest.mark.skipif(not shutil.which('forge') or not (Path.home() / '.svm/0.8.20/solc-0.8.20').exists(),
                    reason='real Forge and cached solc required')
def test_real_fix_that_blocks_all_withdrawals_is_a_regression(tmp_path):
    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    export(repo, bundle)
    source = repo / 'src/Vault.sol'
    source.write_text(source.read_text().replace('unchecked {', 'require(amount == 0); unchecked {'))
    git(repo, 'add', '.')
    git(repo, 'commit', '-qm', 'bad fix blocks legitimate withdrawals')
    result = verify_fix(bundle, repo, 'HEAD')
    assert result['status'] == 'regression', result


@pytest.mark.skipif(not shutil.which('anvil') or not (Path.home() / '.svm/0.8.20/solc-0.8.20').exists(),
                    reason='local Anvil, Forge and cached solc required')
def test_real_fork_replay_checks_chain_and_block(tmp_path, monkeypatch):
    import socket
    import time
    import urllib.request

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    url = f'http://127.0.0.1:{port}'
    proc = subprocess.Popen(['anvil', '--port', str(port), '--chain-id', '31337', '--silent'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def rpc(method, params):
            request = urllib.request.Request(url, json.dumps({
                'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params,
            }).encode(), {'Content-Type': 'application/json'})
            with urllib.request.urlopen(request, timeout=2) as response:
                return json.load(response)['result']
        for _ in range(100):
            try:
                rpc('eth_chainId', [])
                break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail('local Anvil did not start')
        for _ in range(3):
            rpc('evm_mine', [])
        repo = project(tmp_path)
        test = repo / 'test/Exploit.t.sol'
        test.write_text(test.read_text().replace('function testExploit() public {',
                                               'function testExploit() public { require(block.number == 3);'))
        git(repo, 'add', '.')
        git(repo, 'commit', '-qm', 'assert fork block')
        bundle = tmp_path / 'bundle'
        bundle_poc(repo, bundle, 'F-1', 'test/Exploit.t.sol', 'testExploit',
                   chain_id=31337, fork_block=3)
        monkeypatch.setenv('AUDIT_REPLAY_TEST_RPC', url)
        result = replay(bundle, rpc_env='AUDIT_REPLAY_TEST_RPC')
        assert result['status'] == 'reproduced', result
        assert url not in json.dumps(result)
        assert result['execution']['fork']['blockHash'] == rpc('eth_getBlockByNumber', ['0x3', False])['hash']
        path = bundle / 'replay-bundle.json'
        manifest = json.loads(path.read_text())
        manifest['chainId'] = 1
        path.write_text(json.dumps(manifest))
        assert replay(bundle, rpc_env='AUDIT_REPLAY_TEST_RPC')['status'] == 'unverified'
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_replay_manifest_inputs_reach_stored_evidence(tmp_path):
    from audit_core.artifact_io import atomic_write_text
    from audit_core.artifact_provenance import begin_run, end_run

    repo = project(tmp_path)
    bundle = tmp_path / 'bundle'
    with patch('audit_core.replay._tool_version', return_value='forge-test'):
        export(repo, bundle)
    artifact = tmp_path / 'audit-output/p9_remediation/fix-comparison.json'
    artifact.parent.mkdir(parents=True)
    begin_run('verify-fix')
    try:
        verify_bundle(bundle)
        atomic_write_text(artifact, json.dumps({'findingId': 'F-1', 'status': 'verified',
                                               'before': {'status': 'passed'}}))
    finally:
        end_run()
    report = explain_finding(artifact.parent.parent, 'F-1')
    assert report['status'] == 'recorded'
    receipt = report['evidence'][0]['receipt']
    assert str(bundle / 'replay-bundle.json') in receipt['inputs']
    assert str(bundle / 'project/src/Vault.sol') in receipt['inputs']
    (bundle / 'project/src/Vault.sol').write_text('changed source')
    assert explain_finding(artifact.parent.parent, 'F-1')['evidence'][0]['freshness'] == 'stale'
