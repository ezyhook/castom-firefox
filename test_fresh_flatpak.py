"""Fresh Flatpak orchestration tests; no downloads or live installations."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import fresh_flatpak as fp
import fresh_layout


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshFlatpak(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.project = self.root/'candidate'
        paths = fresh_layout.stage_project(self.project)
        self.store = paths.directory('flatpak')
        self.mod = Mock()
        self.mod.store_env.return_value = (self.store, {'FLATPAK_USER_DIR': str(self.store)})
        self.start(patch.object(fp.installer, 'load_private', return_value=self.mod))
        self.query = self.start(patch.object(fp.installer, 'run', return_value='flathub https://dl.flathub.org/repo/'))
        self.run = self.start(patch.object(fp.subprocess, 'run'))

    def start(self, p):
        value = p.start()
        self.addCleanup(p.stop)
        return value

    def test_existing_verified_install(self):
        self.assertEqual(fp.install(self.project), self.store)
        self.run.assert_not_called()
        self.assertEqual(self.mod.verify.call_count, 2)

    def test_clean_install(self):
        self.query.side_effect = ['', 'flathub https://dl.flathub.org/repo/']
        self.mod.verify.side_effect = [ValueError('not installed'), None]
        self.assertEqual(fp.install(self.project), self.store)
        calls = self.run.call_args_list
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0].args[0], ['/usr/bin/flatpak', 'remote-add', '--user', fp.REMOTE, fp.REPO])
        self.assertIn(fp.REF, calls[1].args[0])
        for call in calls:
            self.assertEqual(call.kwargs['env']['FLATPAK_USER_DIR'], str(self.store))
            self.assertIn('--user', call.args[0])
            self.assertNotIn('--system', call.args[0])

    def test_unknown_remote_refused(self):
        self.query.return_value = 'unknown https://example.invalid/repo/'
        with self.assertRaises(ValueError):
            fp.install(self.project)
        self.run.assert_not_called()

    def test_unsigned_remote_refused(self):
        self.query.return_value = 'flathub https://dl.flathub.org/repo/ no-gpg-verify'
        with self.assertRaises(ValueError):
            fp.install(self.project)
        self.run.assert_not_called()

    def test_wrong_store_refused(self):
        self.mod.store_env.return_value = (self.root/'other', {})
        with self.assertRaises(ValueError):
            fp.install(self.project)
        self.run.assert_not_called()

    def test_modified_source_refused(self):
        (self.project/'app/core/private-flatpak.py').write_text('modified')
        with self.assertRaises(ValueError):
            fp.install(self.project)
        self.run.assert_not_called()

    def test_legacy_layout_refused(self):
        legacy = self.root/'legacy'
        legacy.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            fp.install(legacy)
        self.run.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
