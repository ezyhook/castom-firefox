"""Fresh layout tests: no live Flatpak, controller, or legacy data mutations."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import fresh_layout as fresh
from project_paths import DIRECTORIES, LEGACY_DIRECTORIES, LAYOUT_BYTES, LAYOUT_MARKER


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshLayout(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.project = self.root/'project'
        self.project.mkdir(mode=0o700)

    def test_empty_layout(self):
        paths = fresh.initialize_data(self.project)
        self.assertEqual(paths.version, 2)
        for key in DIRECTORIES:
            directory = paths.directory(key)
            self.assertTrue(directory.is_dir())
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.project/'data'/LAYOUT_MARKER).read_bytes(), LAYOUT_BYTES)
        for old in LEGACY_DIRECTORIES.values():
            self.assertFalse((self.project/old).exists())

    def test_existing_data_preserved(self):
        data = self.project/'data'
        data.mkdir(mode=0o700)
        marker = data/'keep'
        marker.write_text('keep')
        with self.assertRaises(ValueError):
            fresh.initialize_data(self.project)
        self.assertEqual(marker.read_text(), 'keep')

    def test_legacy_data_preserved(self):
        old = self.project/LEGACY_DIRECTORIES['profiles']
        old.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            fresh.initialize_data(self.project)
        self.assertTrue(old.is_dir())
        self.assertFalse((self.project/'data').exists())

    def test_symlink_refused(self):
        (self.project/'data').symlink_to(self.root/'missing')
        with self.assertRaises(ValueError):
            fresh.initialize_data(self.project)
        self.assertTrue((self.project/'data').is_symlink())

    def test_failure_does_not_publish(self):
        with patch.object(fresh, 'publish_file', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                fresh.initialize_data(self.project)
        self.assertEqual(list(self.project.iterdir()), [])

    def test_stage_project(self):
        target = self.root/'fresh'
        paths = fresh.stage_project(target)
        self.assertEqual(paths.version, 2)
        self.assertTrue((target/'castom-firefox').stat().st_mode & 0o100)
        self.assertTrue((target/'app/core/project_paths.py').is_file())
        self.assertEqual(list(paths.directory('profiles').iterdir()), [])
        with self.assertRaises(ValueError):
            fresh.stage_project(target)

    def test_existing_project_refused(self):
        with self.assertRaises(ValueError):
            fresh.stage_project(self.project)
        self.assertEqual(list(self.project.iterdir()), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
