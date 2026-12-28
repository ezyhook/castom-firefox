"""Exercise the application guard with real independent process locks."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2]/'payload/app/core/update_guard.py'
spec = importlib.util.spec_from_file_location('candidate_update_guard', SOURCE)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

CHILD = """
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('guard_child', sys.argv[1])
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
g.runtime_directory = lambda: pathlib.Path(sys.argv[2])
try:
    with g.guard(exclusive=sys.argv[3] == 'exclusive'):
        print('ACQUIRED')
except ValueError as exc:
    print(str(exc))
    sys.exit(7)
"""


class Guard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root/'castom-firefox-update.lock'
        mock = patch.object(g, 'runtime_directory', return_value=self.root)
        mock.start()
        self.addCleanup(mock.stop)

    def child(self, exclusive=False):
        return subprocess.run([sys.executable, '-B', '-c', CHILD, str(SOURCE),
                               str(self.root), 'exclusive' if exclusive else 'shared'],
                              capture_output=True, text=True, timeout=5)

    def test_shared_nested(self):
        with g.guard(), g.guard():
            self.assertEqual(self.child().returncode, 0)
            self.assertEqual(self.child(True).returncode, 7)

    def test_exclusive_blocks_other_processes(self):
        with g.guard(exclusive=True):
            for exclusive in (False, True):
                result = self.child(exclusive)
                self.assertEqual(result.returncode, 7, result.stderr)
                self.assertIn('active', result.stdout)
        self.assertEqual(self.child(True).returncode, 0)

    def test_no_implicit_upgrade(self):
        with g.guard():
            with self.assertRaises(ValueError):
                with g.guard(exclusive=True):
                    self.fail('Unexpected upgrade')

    def test_stale_layout(self):
        with patch('project_paths.layout_version', return_value=2):
            with self.assertRaisesRegex(ValueError, 'Data layout changed'):
                with g.guard(project=self.root, expected_layout=1):
                    self.fail('Stale operation allowed')
        self.assertEqual(self.child(True).returncode, 0)

    def test_expected_layout(self):
        with patch('project_paths.layout_version', return_value=1):
            with g.guard(project=self.root, expected_layout=1):
                pass

    def test_partial_layout_arguments(self):
        with self.assertRaises(ValueError):
            with g.guard(project=self.root):
                self.fail('Incomplete arguments')

    def test_hardlink_rejected(self):
        self.path.touch(mode=0o600)
        os.link(self.path, self.root/'alias')
        with self.assertRaises(ValueError):
            with g.guard():
                self.fail('Unsafe lock')

    def test_symlink_rejected(self):
        other = self.root/'other'
        other.write_text('keep')
        self.path.symlink_to(other)
        with self.assertRaises(OSError):
            with g.guard():
                self.fail('Unsafe lock')
        self.assertEqual(other.read_text(), 'keep')


if __name__ == '__main__':
    unittest.main(verbosity=2)
