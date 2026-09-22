"""Portable Foundry PoCs and isolated, controlled before/after verification.

Bundles are directories with a versioned manifest and content-addressed files.
No checkout mutation, dependency fetching, or arbitrary shell commands occur.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.artifact_provenance import observe_read
from audit_core.phases.p0_scoping.sbom_ingestion import detect_compiler
from audit_core.runner import run

MANIFEST = 'replay-bundle.json'


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _relative(value: str) -> Path:
    path = Path(value)
    if not value or path.is_absolute() or '..' in path.parts or path == Path('.'):
        raise ValueError(f'expected a relative path within the project: {value!r}')
    return path


def _git(repo: Path, *args: str) -> str:
    result = run(['git', *args], cwd=repo, timeout=60)
    if result.returncode:
        raise ValueError('git snapshot failed: ' + (result.stderr or '')[:1000])
    return result.stdout.strip()


def _snapshot(repo: Path, revision: str, destination: Path) -> str:
    commit = _git(repo, 'rev-parse', '--verify', '--end-of-options', revision + '^{commit}')
    if not re.fullmatch(r'[0-9a-f]{40,64}', commit):
        raise ValueError('could not resolve an immutable commit')
    tree = _git(repo, 'ls-tree', '-r', commit)
    submodules = []
    for line in tree.splitlines():
        if line.startswith('160000 '):
            metadata, path = line.split('\t', 1)
            submodules.append((metadata.split()[-1], _relative(path)))
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination.parent / (destination.name + '.tar')
    _git(repo, 'archive', '--format=tar', '--output=' + str(archive), commit)
    try:
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                rel = _relative(member.name.rstrip('/'))
                if not (member.isdir() or member.isfile()):
                    raise ValueError('snapshot links and special files are unsupported: ' + member.name)
                if rel.name == '.env' or rel.name.startswith('.env.') or rel.suffix in {'.pem', '.key'}:
                    raise ValueError('snapshot contains a credential-like file: ' + member.name)
                target = destination / rel
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    stream = tar.extractfile(member)
                    if stream is None:
                        raise ValueError('unreadable archive member')
                    with stream, target.open('wb') as out:
                        shutil.copyfileobj(stream, out)
    finally:
        archive.unlink(missing_ok=True)
    for revision, subpath in submodules:
        child = repo / subpath
        if not child.is_dir() or not child.resolve().is_relative_to(repo.resolve()):
            raise ValueError('initialize the pinned submodule before exporting: ' + str(subpath))
        _snapshot(child, revision, destination / subpath)
    return commit


def _tool_version() -> str:
    result = run(['forge', '--version'], cwd=Path.cwd(), timeout=15)
    if result.returncode or not result.stdout.strip():
        raise ValueError('Forge must be installed to capture or check its version')
    return result.stdout.strip()


def bundle_poc(repo: Path, destination: Path, finding_id: str, test_path: str,
               test_name: str, *, revision: str = 'HEAD', seed: int = 1,
               chain_id: int | None = None, fork_block: int | None = None,
               harness: Path | None = None, regression_test: str = '') -> dict:
    """Capture a committed Foundry project plus an optional explicit PoC harness."""
    repo, destination = repo.resolve(), destination.resolve()
    _relative(test_path)
    if not finding_id.strip() or not re.fullmatch(r'[A-Za-z_$][\w$]*', test_name):
        raise ValueError('finding ID and an exact Solidity test function name are required')
    if type(seed) is not int or seed < 0 or seed >= 2**256:
        raise ValueError('seed must be a uint256')
    if (chain_id is None) != (fork_block is None) or (chain_id is not None and chain_id <= 0) or (fork_block is not None and fork_block < 0):
        raise ValueError('fork replay requires both positive chain_id and nonnegative fork_block')
    if destination.exists():
        raise ValueError('bundle destination already exists')
    if destination.is_relative_to(repo):
        raise ValueError('place the bundle outside the target repository')
    if regression_test and not re.fullmatch(r'[A-Za-z_$][\w$]*', regression_test):
        raise ValueError('regression_test must be an exact Solidity test function name')
    version = _tool_version()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.poc-export-', dir=destination.parent) as tmp:
        stage = Path(tmp) / 'bundle'
        stage.mkdir()
        commit = _snapshot(repo, revision, stage / 'project')
        project = stage / 'project'
        if not (project / 'foundry.toml').is_file():
            raise ValueError('revision must contain foundry.toml at the project root')
        if harness is not None:
            if not harness.is_file() or harness.is_symlink():
                raise ValueError('harness must be a regular Solidity file')
            target = project / _relative(test_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(harness, target)
        if not (project / test_path).is_file() or not test_path.endswith('.sol'):
            raise ValueError('PoC test_path must name a captured Solidity test')
        compiler, pinned = detect_compiler(project)
        if not pinned:
            raise ValueError('pin an exact solc version in foundry.toml before export')
        files = {p.relative_to(stage).as_posix(): _digest(p)
                 for p in sorted(project.rglob('*')) if p.is_file()}
        manifest = {'schemaVersion': 1, 'findingId': finding_id, 'commit': commit,
                    'forgeVersion': version, 'compiler': compiler, 'seed': seed,
                    'chainId': chain_id, 'forkBlock': fork_block,
                    'testPath': test_path, 'testName': test_name,
                    'regressionTest': regression_test, 'files': files,
                    'expectedOutcome': 'exploit-still-works',
                    'execution': 'Forge JSON; offline dependencies; FFI disabled',
                    'harnessOverlay': harness is not None}
        (stage / MANIFEST).write_text(json.dumps(manifest, indent=2) + '\n')
        (stage / 'README.md').write_text(
            'Run: audit-core replay <this-directory>\n'
            'For fork replay supply --rpc-env NAME; RPC credentials are not bundled.\n'
            'Install the recorded Forge and solc versions before replay.\n')
        stage.rename(destination)
    return {'status': 'bundled', 'bundle': str(destination), 'manifest': manifest}


def verify_bundle(bundle: Path) -> dict:
    """Validate the manifest and exact file set before any project executes."""
    bundle = bundle.resolve()
    raw_manifest = (bundle / MANIFEST).read_text()
    manifest = json.loads(raw_manifest)
    observe_read(bundle / MANIFEST, raw_manifest)
    if not isinstance(manifest, dict) or manifest.get('schemaVersion') != 1:
        raise ValueError('unsupported replay bundle schema')
    if not re.fullmatch(r'[0-9a-f]{40,64}', str(manifest.get('commit', ''))):
        raise ValueError('invalid captured commit')
    if not re.fullmatch(r'\d+\.\d+\.\d+', str(manifest.get('compiler', ''))):
        raise ValueError('bundle compiler must be an exact version')
    if manifest.get('expectedOutcome') != 'exploit-still-works':
        raise ValueError('unsupported expected exploit outcome')
    chain, block = manifest.get('chainId'), manifest.get('forkBlock')
    if (chain is None) != (block is None) or (chain is not None and (
        type(chain) is not int or chain <= 0 or type(block) is not int or block < 0
    )):
        raise ValueError('invalid fork chain/block identity')
    regression = manifest.get('regressionTest', '')
    if not isinstance(regression, str) or (regression and not re.fullmatch(r'[A-Za-z_$][\w$]*', regression)):
        raise ValueError('invalid regression test selector')
    if (bundle / 'project').is_symlink():
        raise ValueError('project root must not be a symlink')
    files = manifest.get('files')
    if not isinstance(files, dict) or not files:
        raise ValueError('bundle has no file inventory')
    for rel, digest in files.items():
        if not isinstance(rel, str) or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('invalid file inventory entry')
        path = bundle / _relative(rel)
        if not rel.startswith('project/') or path.is_symlink() or not path.resolve().is_relative_to(bundle):
            raise ValueError('unsafe bundle path: ' + rel)
        if not path.is_file() or _digest(path) != digest:
            raise ValueError('bundle content mismatch: ' + rel)
        try:
            observe_read(path, path.read_text())
        except UnicodeError:
            pass  # binary assets are versioned by the manifest's byte inventory
    actual = {p.relative_to(bundle).as_posix() for p in (bundle / 'project').rglob('*')
              if p.is_file() or p.is_symlink()}
    if actual != set(files):
        raise ValueError('bundle contains unrecorded project files')
    if 'project/' + str(manifest.get('testPath')) not in files:
        raise ValueError('PoC harness is absent from the inventory')
    for key in ('testName',):
        if not re.fullmatch(r'[A-Za-z_$][\w$]*', str(manifest.get(key, ''))):
            raise ValueError('invalid test selector')
    if type(manifest.get('seed')) is not int or not 0 <= manifest['seed'] < 2**256:
        raise ValueError('invalid seed')
    if not isinstance(manifest.get('forgeVersion'), str) or not manifest['forgeVersion']:
        raise ValueError('missing Forge version')
    return manifest


def test_outcome(stdout: str, returncode: int, test_path: str, test_name: str) -> dict:
    """A selected Forge result is evidence; an exit code alone is not. Pure."""
    if returncode not in (0, 1):
        return {'status': 'unverified', 'reason': 'process did not complete normally'}
    try:
        payload = json.loads(stdout)
    except ValueError:
        return {'status': 'unverified', 'reason': 'no structured Forge results'}
    statuses: list[str | None] = []
    if isinstance(payload, dict):
        for suite_id, suite in payload.items():
            if suite_id.rsplit(':', 1)[0] != test_path or not isinstance(suite, dict):
                continue
            tests = suite.get('test_results') or {}
            if isinstance(tests, dict):
                statuses.extend(row.get('status') for name, row in tests.items()
                                if name.split('(')[0] == test_name and isinstance(row, dict))
    if len(statuses) != 1 or not isinstance(statuses[0], str) or statuses[0] not in {'Success', 'Failure'}:
        return {'status': 'unverified', 'reason': 'expected exactly one executed target test'}
    if statuses[0] == 'Success' and returncode == 0:
        return {'status': 'passed', 'reason': 'selected test passed'}
    if statuses[0] == 'Failure' and returncode == 1:
        return {'status': 'failed', 'reason': 'selected test failed'}
    return {'status': 'unverified', 'reason': 'test result and process result disagree'}


def _execute(project: Path, manifest: dict, test_name: str, rpc_env: str,
             timeout: int) -> dict:
    if not 1 <= timeout <= 3600:
        raise ValueError('timeout must be between 1 and 3600 seconds')
    argv = ['forge', 'test', '--json', '--offline', '--threads', '1', '--use', manifest['compiler'],
            '--match-path', manifest['testPath'], '--match-test', '^' + re.escape(test_name) + r'\(',
            '--fuzz-seed', hex(manifest['seed'])]
    env = {'FOUNDRY_FFI': 'false', 'FOUNDRY_PROFILE': 'default', 'RAYON_NUM_THREADS': '1'}
    fork = None
    if manifest.get('chainId') is not None:
        if not rpc_env or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', rpc_env) or not os.environ.get(rpc_env):
            return {'status': 'unverified', 'reason': 'fork replay requires an RPC environment variable'}
        url = os.environ[rpc_env]
        try:
            def rpc(method: str, params: list) -> object:
                request = urllib.request.Request(url, json.dumps({
                    'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params,
                }).encode(), {'Content-Type': 'application/json'})
                with urllib.request.urlopen(request, timeout=15) as response:
                    return json.load(response)['result']
            actual_chain = int(str(rpc('eth_chainId', [])), 16)
            block = rpc('eth_getBlockByNumber', [hex(manifest['forkBlock']), False])
            if actual_chain != manifest['chainId'] or not isinstance(block, dict) or not block.get('hash'):
                return {'status': 'unverified', 'reason': 'RPC chain or block does not match the bundle'}
            fork = {'chainId': actual_chain, 'blockHash': block['hash']}
        except Exception:
            return {'status': 'unverified', 'reason': 'could not verify the RPC chain and fork block'}
        env['FOUNDRY_ETH_RPC_URL'] = url
        argv += ['--rpc-url', url, '--fork-block-number', str(manifest['forkBlock']), '--chain-id', str(manifest['chainId'])]
    result = run(argv, cwd=project, timeout=timeout, env=env, memory_mb=4096)
    outcome = test_outcome(result.stdout or '', result.returncode, manifest['testPath'], test_name)
    recorded_command = list(argv)
    if '--rpc-url' in recorded_command:
        recorded_command[recorded_command.index('--rpc-url') + 1] = '${' + rpc_env + '}'
    outcome.update({'sandbox': getattr(result, 'sandbox', 'none'),
                    'resourceReason': getattr(result, 'skipped_reason', ''),
                    'fork': fork, 'command': recorded_command, 'returncode': result.returncode,
                    'stdoutSha256': hashlib.sha256((result.stdout or '').encode()).hexdigest(),
                    'stderrSha256': hashlib.sha256((result.stderr or '').encode()).hexdigest()})
    return outcome


def replay(bundle: Path, *, rpc_env: str = '', timeout: int = 180) -> dict:
    manifest = verify_bundle(bundle)
    if _tool_version() != manifest['forgeVersion']:
        return {'status': 'unverified', 'reason': 'Forge version differs from the bundle'}
    with tempfile.TemporaryDirectory(prefix='audit-poc-replay-') as tmp:
        project = Path(tmp) / 'project'
        shutil.copytree(bundle.resolve() / 'project', project)
        outcome = _execute(project, manifest, manifest['testName'], rpc_env, timeout)
    status = {'passed': 'reproduced', 'failed': 'not-reproduced'}.get(outcome['status'], 'unverified')
    return {'schemaVersion': 1, 'status': status, 'findingId': manifest['findingId'],
            'commit': manifest['commit'], 'bundleManifestSha256': _digest(bundle / MANIFEST),
            'expectedOutcome': manifest['expectedOutcome'],
            'execution': outcome}


def compare_outcomes(before: dict, after: dict, regression_before: dict,
                     regression_after: dict) -> str:
    """Only a working baseline plus neutralisation and preserved behavior verifies a fix."""
    if before.get('status') != 'passed':
        return 'unverified'
    if after.get('status') == 'passed':
        return 'exploit-still-works'
    if regression_before.get('status') == 'passed' and regression_after.get('status') == 'failed':
        return 'regression'
    if after.get('status') == 'failed' and all(
        r.get('status') == 'passed' for r in (regression_before, regression_after)
    ):
        return 'verified'
    return 'unverified'


def verify_fix(bundle: Path, repo: Path, fixed_revision: str, *, rpc_env: str = '',
               timeout: int = 180, output: Path | None = None) -> dict:
    manifest = verify_bundle(bundle)
    if not manifest.get('regressionTest'):
        raise ValueError('bundle must declare a legitimate-behavior regression_test for fix verification')
    if _tool_version() != manifest['forgeVersion']:
        return {'status': 'unverified', 'reason': 'Forge version differs from the bundle'}
    with tempfile.TemporaryDirectory(prefix='audit-fix-compare-') as tmp:
        root = Path(tmp)
        before = root / 'before'
        shutil.copytree(bundle.resolve() / 'project', before)
        after = root / 'after'
        commit = _snapshot(repo.resolve(), fixed_revision, after)
        if commit == manifest['commit']:
            raise ValueError('fixed revision must differ from the vulnerable revision')
        # The PoC/regression harness and build configuration are controls, not
        # patchable evidence. Neither can be weakened by the fix under test.
        controls = [manifest['testPath'], 'foundry.toml', 'remappings.txt', 'foundry.lock']
        directories = {'lib', 'test', 'tests'}
        parent = Path(manifest['testPath']).parent.as_posix()
        if parent != '.':
            directories.add(parent)
        for rel in sorted(directories, key=len):
            source, dest = before / rel, after / rel
            if dest.is_dir():
                shutil.rmtree(dest)
            elif dest.exists():
                dest.unlink()
            if source.is_dir():
                shutil.copytree(source, dest)
        for rel in controls:
            source, dest = before / rel, after / rel
            if source.is_file():
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest)
            elif dest.is_file():
                dest.unlink()
        # Each test invocation receives a fresh copy so tests cannot influence
        # their counterpart through cache files or filesystem writes.
        outcomes = []
        for index, (project, name) in enumerate((
            (before, manifest['testName']), (after, manifest['testName']),
            (before, manifest['regressionTest']), (after, manifest['regressionTest']),
        )):
            workspace = root / f'run-{index}'
            shutil.copytree(project, workspace)
            outcomes.append(_execute(workspace, manifest, name, rpc_env, timeout))
    status = compare_outcomes(*outcomes)
    if len({json.dumps(row.get('fork'), sort_keys=True) for row in outcomes}) > 1:
        status = 'unverified'
    result = {'schemaVersion': 1, 'findingId': manifest['findingId'], 'status': status,
              'beforeCommit': manifest['commit'], 'afterCommit': commit,
              'bundleManifestSha256': _digest(bundle / MANIFEST),
              'before': outcomes[0], 'after': outcomes[1],
              'regressionBefore': outcomes[2], 'regressionAfter': outcomes[3],
              'controls': {'testPath': manifest['testPath'], 'seed': manifest['seed'],
                           'chainId': manifest.get('chainId'), 'forkBlock': manifest.get('forkBlock'),
                           'compiler': manifest['compiler'], 'forgeVersion': manifest['forgeVersion']},
              'notes': 'Verification is limited to the captured exploit and legitimate-behavior tests.'}
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(output, json.dumps(result, indent=2) + '\n')
    return result
