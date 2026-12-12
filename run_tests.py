#!/usr/bin/env python3
"""Run every root test suite in its own process and report all failures."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
# New suites belong to the current product unless explicitly classified here.
LEGACY = frozenset({
    'test_current.py', 'test_installer.py', 'test_migration.py',
    'test_universal.py', 'test_data_migration.py', 'test_flatpak_migration.py',
    'test_flatpak_real.py', 'test_migration_transaction.py',
    'test_migration_locks.py',
})
# Only these reviewed temporary-filesystem simulations may run as root. Never
# discover arbitrary tests with privileges or install a real service in CI.
ROOT_SIMULATIONS = (
    'test_trusted_runtime.TrustedRuntime.test_runtime_publish_and_failed_verification_preserves_old_copy',
    'test_trusted_runtime.TrustedRuntime.test_restart_reuses_exact_runtime_and_refuses_exchange_with_sessions',
    'test_trusted_runtime.TrustedRuntime.test_wrong_artifact_owner',
    'test_trusted_runtime.TrustedRuntime.test_user_writable_runtime_parent_refused',
    'test_runtime_update.RuntimeUpdate.test_materialize_new_authorization_and_rebuild_after_reboot',
    'test_runtime_update.RuntimeUpdate.test_administrator_blocks_new_broker_start_without_blocking_bootstrap',
    'test_runtime_update.RuntimeUpdate.test_trial_proof_binds_candidate_and_authorization_after_cleanup',
)


def suites(group, root=HERE):
    found = sorted(p.name for p in Path(root).glob('test_*.py') if p.is_file())
    if not found:
        raise ValueError('No root test suites found')
    missing = LEGACY - set(found)
    if missing:
        raise ValueError('Stale legacy suite inventory: ' + ', '.join(sorted(missing)))
    return [name for name in found if group == 'all' or
            ((name in LEGACY) == (group == 'legacy'))]


def run(group='all', root=HERE, timeout=300, root_simulations=False):
    root = Path(root)
    if root_simulations:
        if os.getuid() != 0:
            raise ValueError('The explicit root simulations require root')
        # -I does not search cwd. Use an explicit reviewed checkout for unittest.
        selected = [(name, [sys.executable, '-I', '-B', '-c',
                     'import runpy,sys;sys.path.insert(0,sys.argv.pop(1));'
                     'runpy.run_module("unittest",run_name="__main__")',
                     str(root), '-v', name]) for name in ROOT_SIMULATIONS]
    else:
        if os.getuid() == 0:
            raise ValueError('Run application test suites as a normal user')
        selected = [(name, [sys.executable, '-B', name]) for name in suites(group, root)]
    results = []
    for name, command in selected:
        print('\n=== ' + name + ' ===', flush=True)
        started = time.monotonic()
        try:
            result = subprocess.run(command, cwd=root, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=timeout,
                                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
            output, code = result.stdout, result.returncode
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or ''
            if isinstance(output, bytes):
                output = output.decode(errors='replace')
            output += '\nERROR: suite exceeded its timeout\n'
            code = 124
        print(output, end='' if output.endswith('\n') else '\n', flush=True)
        results.append({'suite': name, 'returncode': code,
                        'seconds': round(time.monotonic() - started, 3)})
    failed = [row['suite'] for row in results if row['returncode']]
    print('\nSUITES: %d completed, %d failed' % (len(results), len(failed)), flush=True)
    for name in failed:
        print('FAILED:', name)
    print('These source tests and root simulations do not attest desktop acceptance.')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', choices=('all', 'current', 'legacy'), default='all')
    parser.add_argument('--root-simulations', action='store_true')
    parser.add_argument('--timeout', type=int, default=300)
    parser.add_argument('--json', type=Path, help='Write a suite result summary')
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    results = run(args.group, timeout=args.timeout, root_simulations=args.root_simulations)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(results, indent=2) + '\n')
    return bool(any(row['returncode'] for row in results))


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
