"""The suite runner discovers new checks and does not hide later failures."""
import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

import run_tests


def package(root, *parts):
    directory = root
    for part in parts:
        directory /= part
        directory.mkdir(exist_ok=True)
        (directory/'__init__.py').touch()
    return directory


class Runner(unittest.TestCase):
    def test_new_suite_runs_after_an_earlier_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            current = package(root, 'tests', 'network')
            (current/'test_first.py').write_text('raise SystemExit(1)\n')
            (current/'test_new_feature.py').write_text("from pathlib import Path\nPath('ran').write_text('yes')\n")
            with patch.object(run_tests, 'REQUIRED_LEGACY', frozenset()), contextlib.redirect_stdout(io.StringIO()):
                result = run_tests.run('current', root=root, timeout=10)
            self.assertEqual([x['returncode'] for x in result], [1, 0])
            self.assertEqual((root/'ran').read_text(), 'yes')

    def test_current_and_legacy_groups_partition_all_suites(self):
        all_suites = set(run_tests.suites('all'))
        current = set(run_tests.suites('current'))
        legacy = set(run_tests.suites('legacy'))
        self.assertFalse(current & legacy)
        self.assertEqual(current | legacy, all_suites)
        self.assertIn('tests/installer/test_fresh_profiles.py', current)
        self.assertIn('tests/runtime/test_update_baseline.py', current)
        self.assertIn('tests/browsers/test_librewolf_portal_probe.py', current)
        self.assertTrue(run_tests.REQUIRED_LEGACY <= legacy)
        self.assertTrue(all(name.startswith('tests/legacy/') for name in legacy))

    def test_nested_suites_found_but_legacy_adapter_inputs_and_fixtures_excluded(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for parts in (('tests', 'network', 'extra'), ('tests', 'legacy'),
                          ('tests', 'legacy', 'compat', 'core'), ('tests', 'fixtures')):
                (package(root, *parts)/'test_probe.py').touch()
            (root/'test_current.py').touch()
            with patch.object(run_tests, 'REQUIRED_LEGACY', frozenset()):
                self.assertEqual(run_tests.suites('current', root),
                                 ['tests/network/extra/test_probe.py'])
                self.assertEqual(run_tests.suites('legacy', root),
                                 ['tests/legacy/test_probe.py'])
                (root/'test_misplaced.py').touch()
                with self.assertRaisesRegex(ValueError, 'Place new suites under tests/'):
                    run_tests.suites('all', root)

    def test_missing_package_and_legacy_inventory_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root/'tests'/'network'
            directory.mkdir(parents=True)
            (directory/'test_new.py').touch()
            with self.assertRaisesRegex(ValueError, 'package directories'):
                run_tests.suites('all', root)
            package(root, 'tests', 'network')
            with self.assertRaisesRegex(ValueError, 'Stale legacy suite inventory'):
                run_tests.suites('all', root)

    def test_installer_compatibility_entry_points_delegate_without_test_logic(self):
        for file in sorted(run_tests.COMPAT_ENTRYPOINTS):
            with self.subTest(file=file), patch('runpy.run_module') as execute:
                runpy.run_path(str(run_tests.HERE/file), run_name='__main__')
                execute.assert_called_once_with(
                    'tests.legacy.' + Path(file).stem, run_name='__main__', alter_sys=True)

    def test_root_simulations_use_fixed_qualified_allowlist(self):
        self.assertEqual(len(run_tests.ROOT_SIMULATIONS), 7)
        self.assertTrue(all(name.startswith(('tests.runtime.test_trusted_runtime.',
                                            'tests.runtime.test_runtime_update.'))
                            for name in run_tests.ROOT_SIMULATIONS))
        with patch.object(run_tests.os, 'getuid', return_value=0), \
             patch.object(run_tests, 'suites', side_effect=AssertionError('unexpected discovery')), \
             patch.object(run_tests.subprocess, 'run',
                          return_value=run_tests.subprocess.CompletedProcess([], 0, '')) as execute, \
             contextlib.redirect_stdout(io.StringIO()):
            results = run_tests.run(root_simulations=True)
        self.assertEqual([row['suite'] for row in results], list(run_tests.ROOT_SIMULATIONS))
        for call, name in zip(execute.call_args_list, run_tests.ROOT_SIMULATIONS):
            command = call.args[0]
            self.assertIn('-I', command)
            self.assertEqual(command[-1], name)


if __name__ == '__main__':
    unittest.main(verbosity=2)
