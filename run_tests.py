#!/usr/bin/env python3
"""Run every discovered test suite in its own process and report all failures."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
# The unchanged installer invokes these three source-only compatibility scripts.
# They are launchers only; the actual suites live in tests/legacy.
COMPAT_ENTRYPOINTS = frozenset({'test_current.py', 'test_installer.py', 'test_universal.py'})
# Directory placement classifies new suites. Preserve the existing legacy
# inventory so an accidental removal cannot silently reduce coverage.
REQUIRED_LEGACY = frozenset({
    'tests/legacy/test_current.py', 'tests/legacy/test_installer.py',
    'tests/legacy/test_migration.py', 'tests/legacy/test_universal.py',
    'tests/legacy/test_data_migration.py', 'tests/legacy/test_flatpak_migration.py',
    'tests/legacy/test_flatpak_real.py', 'tests/legacy/test_migration_transaction.py',
    'tests/legacy/test_migration_locks.py',
})
# Only these reviewed temporary-filesystem simulations may run as root. Never
# discover arbitrary tests with privileges or install a real service in CI.
ROOT_SIMULATIONS = (
    'tests.runtime.test_trusted_runtime.TrustedRuntime.test_runtime_publish_and_failed_verification_preserves_old_copy',
    'tests.runtime.test_trusted_runtime.TrustedRuntime.test_restart_reuses_exact_runtime_and_refuses_exchange_with_sessions',
    'tests.runtime.test_trusted_runtime.TrustedRuntime.test_wrong_artifact_owner',
    'tests.runtime.test_trusted_runtime.TrustedRuntime.test_user_writable_runtime_parent_refused',
    'tests.runtime.test_runtime_update.RuntimeUpdate.test_materialize_new_authorization_and_rebuild_after_reboot',
    'tests.runtime.test_runtime_update.RuntimeUpdate.test_administrator_blocks_new_broker_start_without_blocking_bootstrap',
    'tests.runtime.test_runtime_update.RuntimeUpdate.test_trial_proof_binds_candidate_and_authorization_after_cleanup',
)


def suites(group, root=HERE):
    root = Path(root)
    unexpected = {p.name for p in root.glob('test_*.py')} - COMPAT_ENTRYPOINTS
    if unexpected:
        raise ValueError('Place new suites under tests/: ' + ', '.join(sorted(unexpected)))
    found = []
    for path in (root/'tests').rglob('test_*.py'):
        relative = path.relative_to(root)
        # Historical adapter inputs run in their staged legacy environment
        # through test_current; frozen payloads are not runnable suites.
        if relative.parts[:2] == ('tests', 'fixtures') or relative.parts[:3] == ('tests', 'legacy', 'compat'):
            continue
        if not path.is_file() or path.is_symlink():
            raise ValueError('Unsafe test suite: ' + str(relative))
        if not all((root.joinpath(*relative.parts[:i])/'__init__.py').is_file()
                   for i in range(1, len(relative.parts))):
            raise ValueError('Test suite requires package directories: ' + str(relative))
        found.append(relative.as_posix())
    if not found:
        raise ValueError('No test suites found under tests/')
    missing = REQUIRED_LEGACY - set(found)
    if missing:
        raise ValueError('Stale legacy suite inventory: ' + ', '.join(sorted(missing)))
    return [name for name in sorted(found) if group == 'all' or
            ((Path(name).parts[1:2] == ('legacy',)) == (group == 'legacy'))]


def module_name(suite):
    return '.'.join(Path(suite).with_suffix('').parts)


def run(group='all', root=HERE, timeout=300, root_simulations=False):
    root = Path(root).resolve()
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
        selected = [(name, [sys.executable, '-B', '-m', module_name(name)])
                    for name in suites(group, root)]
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
