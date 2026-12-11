"""Fresh deployment orchestration tests; no downloads or privileged actions."""
import contextlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import fresh_install as install


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshInstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.target = self.root/'candidate'
        self.binary = self.root/'binary'
        self.digest = 'a'*64
        self.events = []
        self.mock(install.installer.h, 'lock', return_value=contextlib.nullcontext())
        self.approve = self.mock(install.universal, 'approved_binary',
                                 return_value=(self.binary, self.digest))
        self.download = self.mock(install.universal, 'download_release',
                                  return_value=(self.binary, self.digest))
        self.runtime = self.mock(install.fresh_runtime, 'prepare', side_effect=self.prepare_runtime)
        self.flatpak = self.mock(install.fresh_flatpak, 'install', side_effect=self.prepare_flatpak)

    def mock(self, module, name, **kwargs):
        p = patch.object(module, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def prepare_runtime(self, project, binary, digest):
        self.events.append('runtime')
        self.assertEqual(project, self.target)
        self.assertEqual(digest, self.digest)
        self.assertTrue((project/'data/state/install/layout.json').is_file())
        return {'active': digest}, 'fixture'

    def prepare_flatpak(self, project):
        self.events.append('flatpak')
        return project/'data/flatpak'

    def test_prepare_new_project(self):
        result = install.prepare(self.target)
        self.assertEqual(result['active'], self.digest)
        self.assertEqual(self.events, ['runtime', 'flatpak'])
        self.download.assert_called_once()
        self.approve.assert_not_called()

    def test_explicit_binary(self):
        install.prepare(self.target, self.binary, self.digest)
        self.download.assert_not_called()
        self.assertEqual(self.events, ['runtime', 'flatpak'])

    def test_repeat_preparation(self):
        install.prepare(self.target)
        install.prepare(self.target)
        self.assertEqual(self.events, ['runtime', 'flatpak']*2)

    def test_existing_legacy_refused(self):
        self.target.mkdir(mode=0o700)
        old = self.target/'profiles-v4'
        old.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            install.prepare(self.target)
        self.assertTrue(old.is_dir())
        self.download.assert_not_called()
        self.assertEqual(self.events, [])

    def test_runtime_failure_stops_before_flatpak(self):
        self.runtime.side_effect = ValueError('injected')
        with self.assertRaisesRegex(ValueError, 'injected'):
            install.prepare(self.target)
        self.flatpak.assert_not_called()
        self.assertTrue((self.target/'data').is_dir())

    def test_existing_profiles_refused(self):
        install.prepare(self.target)
        (self.target/'data/profiles/demo').mkdir(mode=0o700)
        self.events.clear()
        with self.assertRaisesRegex(ValueError, 'empty profiles'):
            install.prepare(self.target)
        self.assertEqual(self.events, [])

    def test_checkout_refused(self):
        with self.assertRaisesRegex(ValueError, 'separate deployment'):
            install.prepare(install.installer.HERE)
        self.download.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
