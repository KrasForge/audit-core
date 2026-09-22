"""CLI adapters for evidence exploration and portable replay workflows."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def dispatch(args: argparse.Namespace) -> None:
    from audit_core.evidence import explain_finding
    from audit_core.replay import bundle_poc, replay, verify_fix

    try:
        if args.command == 'explain-finding':
            result = explain_finding(args.output_dir, args.finding_id)
        elif args.command == 'bundle-poc':
            result = bundle_poc(args.repo, args.destination, args.finding_id,
                                args.test_path, args.test_name, revision=args.revision,
                                seed=args.seed, chain_id=args.chain_id, fork_block=args.fork_block,
                                harness=args.harness, regression_test=args.regression_test)
        elif args.command == 'replay':
            result = replay(args.bundle, rpc_env=args.rpc_env, timeout=args.timeout)
        else:
            result = verify_fix(args.bundle, args.repo, args.fixed_revision,
                                rpc_env=args.rpc_env, timeout=args.timeout, output=args.result)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(result, indent=2))
    if result['status'] not in {'recorded', 'bundled', 'reproduced', 'verified'}:
        raise SystemExit(2)


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser('explain-finding', help='Trace a finding through phase artifacts and input receipts')
    p.add_argument('finding_id')
    p.add_argument('--output-dir', type=Path, required=True)
    p.set_defaults(func=dispatch)
    p = sub.add_parser('bundle-poc', help='Export a pinned, portable Foundry PoC project')
    p.add_argument('repo', type=Path)
    p.add_argument('destination', type=Path)
    p.add_argument('--finding-id', required=True)
    p.add_argument('--test-path', required=True)
    p.add_argument('--test-name', required=True)
    p.add_argument('--revision', default='HEAD')
    p.add_argument('--seed', type=int, default=1)
    p.add_argument('--chain-id', type=int)
    p.add_argument('--fork-block', type=int)
    p.add_argument('--harness', type=Path)
    p.add_argument('--regression-test', default='')
    p.set_defaults(func=dispatch)
    for command, help_text in [('replay', 'Replay a captured PoC without modifying the bundle'),
                               ('verify-fix', 'Compare vulnerable and fixed commits with identical tests')]:
        p = sub.add_parser(command, help=help_text)
        p.add_argument('bundle', type=Path)
        p.add_argument('--rpc-env', default='')
        p.add_argument('--timeout', type=int, default=180)
        if command == 'verify-fix':
            p.add_argument('--repo', type=Path, required=True)
            p.add_argument('--fixed-revision', required=True)
            p.add_argument('--result', type=Path)
        p.set_defaults(func=dispatch)
