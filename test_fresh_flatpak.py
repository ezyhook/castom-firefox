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
        self.mod.browser_spec.side_effect = fp.installer.load_private(self.project).browser_spec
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
        self.assertIn('app/org.mozilla.firefox/x86_64/stable', calls[1].args[0])
        for call in calls:
            self.assertEqual(call.kwargs['env']['FLATPAK_USER_DIR'], str(self.store))
            self.assertIn('--user', call.args[0])
            self.assertNotIn('--system', call.args[0])

    def optional_remote(self, listed='', origin='flathub'):
        self.query.side_effect = ['flathub https://dl.flathub.org/repo/',
                                  'flathub https://dl.flathub.org/repo/', listed, origin]

    def test_optional_librewolf_installs_only_its_ref(self):
        self.optional_remote('app/org.mozilla.firefox/x86_64/stable')
        self.assertEqual(fp.install(self.project,browser='librewolf'),self.store)
        self.run.assert_called_once()
        call=self.run.call_args
        self.assertEqual(call.args[0],['/usr/bin/flatpak','install','--user',
                                      '--noninteractive','--assumeyes','flathub',
                                      'app/io.gitlab.librewolf-community/x86_64/stable'])
        self.assertEqual(call.kwargs['env']['FLATPAK_USER_DIR'],str(self.store))
        self.assertEqual(self.mod.verify.call_count,3)
        self.assertEqual(self.mod.verify.call_args_list[1].kwargs,{'browser':'librewolf'})

    def test_optional_existing_librewolf_is_verified_not_reinstalled(self):
        self.optional_remote('io.gitlab.librewolf-community/x86_64/stable')
        fp.install(self.project,browser='librewolf')
        self.run.assert_not_called()
        self.assertEqual(self.mod.verify.call_args_list[1].kwargs,{'browser':'librewolf'})

    def test_optional_browser_wrong_origin_is_refused(self):
        self.optional_remote('app/io.gitlab.librewolf-community/x86_64/stable',
                             origin='untrusted')
        with self.assertRaisesRegex(ValueError,'expected Flathub remote'):
            fp.install(self.project,browser='librewolf')
        self.run.assert_not_called()

    def test_optional_bad_existing_librewolf_is_not_repaired_silently(self):
        self.optional_remote('app/io.gitlab.librewolf-community/x86_64/stable')
        self.mod.verify.side_effect = [None,ValueError('bad deployment')]
        with self.assertRaisesRegex(ValueError,'bad deployment'):
            fp.install(self.project,browser='librewolf')
        self.run.assert_not_called()

    def test_optional_browser_requires_verified_firefox(self):
        self.optional_remote()
        self.mod.verify.side_effect = ValueError('bad Firefox baseline')
        with self.assertRaisesRegex(ValueError,'bad Firefox baseline'):
            fp.install(self.project,browser='librewolf')
        self.run.assert_not_called()

    def test_optional_browser_requires_existing_signed_remote(self):
        for output in ('', 'flathub https://dl.flathub.org/repo/ no-gpg-verify'):
            self.query.side_effect = None
            self.query.return_value = output
            with self.subTest(output=output),self.assertRaises(ValueError):
                fp.install(self.project,browser='librewolf')
        self.run.assert_not_called()

    def test_arbitrary_browser_ref_is_rejected(self):
        with self.assertRaises(ValueError):
            fp.install(self.project,browser='app/example.invalid/x86_64/stable')
        self.run.assert_not_called()
        self.query.assert_not_called()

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
