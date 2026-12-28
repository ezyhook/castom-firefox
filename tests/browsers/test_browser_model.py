"""Browser identity and private deployment verification without live Flatpak."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

CORE = Path(__file__).resolve().parents[2]/'payload/app/core'
sys.path.insert(0, str(CORE))
from browser_model import BROWSERS, browser_from_config, browser_spec

module_spec = importlib.util.spec_from_file_location('cf_private_browser_test',
                                                     CORE/'private-flatpak.py')
private = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(private)


class BrowserModel(unittest.TestCase):
    def test_exact_allowlisted_identities(self):
        self.assertEqual(set(BROWSERS), {'firefox', 'librewolf'})
        self.assertEqual(browser_spec().ref, 'app/org.mozilla.firefox/x86_64/stable')
        wolf = browser_spec('librewolf')
        self.assertEqual(wolf.ref, 'app/io.gitlab.librewolf-community/x86_64/stable')
        self.assertEqual((wolf.command, wolf.profile_directory), ('librewolf', 'librewolf'))

    def test_legacy_config_read_is_non_mutating(self):
        config = {'name': 'old', 'network_mode': 'tun'}
        before = dict(config)
        self.assertEqual(browser_from_config(config).key, 'firefox')
        self.assertEqual(config, before)
        self.assertEqual(browser_from_config({'browser':'librewolf'}).key, 'librewolf')

    def test_invalid_type_does_not_fall_back(self):
        for value in (None, '', 'Firefox', 'chromium', '../firefox',
                      'app/org.mozilla.firefox/x86_64/stable', 1, True, [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                browser_from_config({'browser':value})
        with self.assertRaises(ValueError):
            browser_from_config([])

    def test_registry_cannot_be_modified(self):
        with self.assertRaises(TypeError):
            BROWSERS['other'] = browser_spec()
        with self.assertRaises(AttributeError):
            browser_spec().command = '/bin/sh'


class PrivateBrowser(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.store = self.base/'private'
        self.store.mkdir()
        self.env = {'FLATPAK_USER_DIR': str(self.store)}
        self.runtime = 'org.freedesktop.Platform/x86_64/26.08'
        self.locations = {}
        self.origin = 'flathub'
        self.remotes = 'flathub https://dl.flathub.org/repo/ system\n'
        self.calls = []
        self.put('runtime/'+self.runtime)
        self.mock = self.enterContext(patch.object(private.subprocess, 'run',
                                                  side_effect=self.query))

    def put(self, ref, location=None):
        path = self.store/ref/('a'*64) if location is None else location
        path.mkdir(parents=True, exist_ok=True)
        self.locations[ref] = path

    def query(self, args, **kwargs):
        self.calls.append(args)
        if args[:3] == ['/usr/bin/flatpak','remotes','--user']:
            return subprocess.CompletedProcess(args, 0, self.remotes, '')
        self.assertEqual(args[:3], ['/usr/bin/flatpak','info','--user'])
        self.assertEqual(kwargs['env']['FLATPAK_USER_DIR'], str(self.store))
        option, ref = args[3:]
        if ref not in self.locations:
            return subprocess.CompletedProcess(args, 1, '', 'not installed')
        value = (self.runtime if option == '--show-runtime' else self.origin
                 if option == '--show-origin' else str(self.locations[ref]))
        return subprocess.CompletedProcess(args, 0, value+'\n', '')

    def test_default_verifies_firefox_only(self):
        self.put(browser_spec().ref)
        private.verify(self.store,self.env)
        self.assertEqual([x[-1] for x in self.calls],
                         [browser_spec().ref, browser_spec().ref, 'runtime/'+self.runtime])

    def test_librewolf_verifies_its_own_app_and_runtime(self):
        wolf = browser_spec('librewolf').ref
        self.put(wolf)
        private.verify(self.store,self.env,browser='librewolf')
        self.assertEqual([x[-1] for x in self.calls], [wolf,wolf,'runtime/'+self.runtime,wolf,'--columns=name,url,options'])

    def test_librewolf_rejects_wrong_origin_or_unsigned_remote(self):
        self.put(browser_spec('librewolf').ref)
        self.origin='other'
        with self.assertRaisesRegex(ValueError,'origin'):
            private.verify(self.store,self.env,browser='librewolf')
        self.origin='flathub'
        for remote in ('flathub https://example.org/repo/ signed',
                       'flathub https://dl.flathub.org/repo/ no-gpg-verify',
                       'flathub https://dl.flathub.org/repo/\nother https://example.org/'):
            self.remotes=remote
            with self.assertRaisesRegex(ValueError,'remote'):
                private.verify(self.store,self.env,browser='librewolf')

    def test_missing_librewolf_never_accepts_firefox(self):
        self.put(browser_spec().ref)
        with self.assertRaisesRegex(ValueError,'deployment missing'):
            private.verify(self.store,self.env,browser='librewolf')
        self.assertEqual([x[-1] for x in self.calls], [browser_spec('librewolf').ref])

    def test_librewolf_outside_private_store_is_rejected(self):
        self.put(browser_spec('librewolf').ref, self.base/'ordinary'/('a'*64))
        with self.assertRaisesRegex(ValueError,'outside private Flatpak'):
            private.verify(self.store,self.env,browser='librewolf')

    def test_symlink_deployment_is_rejected(self):
        wolf=browser_spec('librewolf').ref
        link=self.store/wolf/('a'*64)
        link.parent.mkdir(parents=True)
        target=self.base/'ordinary'
        target.mkdir()
        link.symlink_to(target, target_is_directory=True)
        self.locations[wolf]=link
        with self.assertRaisesRegex(ValueError,'outside private Flatpak'):
            private.verify(self.store,self.env,browser='librewolf')

    def test_missing_runtime_refused(self):
        self.put(browser_spec('librewolf').ref)
        del self.locations['runtime/'+self.runtime]
        with self.assertRaisesRegex(ValueError,'deployment missing'):
            private.verify(self.store,self.env,browser='librewolf')

    def test_invalid_selector_and_store_do_not_invoke_flatpak(self):
        with self.assertRaises(ValueError):
            private.verify(self.store,self.env,browser='/bin/sh')
        with self.assertRaisesRegex(ValueError,'store mismatch'):
            private.verify(self.store,{},browser='librewolf')
        self.mock.assert_not_called()

    def test_managed_launch_injects_only_the_selected_ref(self):
        self.put(browser_spec('librewolf').ref)
        with patch.object(private,'store_env',return_value=(self.store,self.env)), \
             patch.object(private.os,'execve') as execute:
            private.main(['run-browser','librewolf','--user','--command=sh','--','-c','fixture'])
        execute.assert_called_once_with('/usr/bin/flatpak',
            ['/usr/bin/flatpak','run','--user','--command=sh',browser_spec('librewolf').ref,'-c','fixture'],self.env)

    def test_managed_launch_missing_package_or_invalid_options_never_executes(self):
        self.put(browser_spec().ref)
        with patch.object(private,'store_env',return_value=(self.store,self.env)), \
             patch.object(private.os,'execve') as execute:
            with self.assertRaisesRegex(ValueError,'deployment missing'):
                private.main(['run-browser','librewolf','--user','--'])
            with self.assertRaisesRegex(ValueError,'Only private'):
                private.main(['run-browser','librewolf','--user','--system','--'])
            execute.assert_not_called()

    def test_verification_cli_does_not_launch(self):
        self.put(browser_spec('librewolf').ref)
        with patch.object(private,'store_env',return_value=(self.store,self.env)), \
             patch.object(private.os,'execve') as execute:
            private.main(['verify-browser','librewolf'])
            execute.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
