"""Activation ordering tests; all privileged commands are mocked."""
import contextlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import fresh_activate as activation


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshActivation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name).resolve()
        (self.project/'data/profiles').mkdir(parents=True)
        self.digest = 'a'*64
        self.mock(activation.installer.h, 'lock', return_value=contextlib.nullcontext())
        self.verify = self.mock(activation, 'verify_prepared')
        self.desktop = self.mock(activation, 'desktop_preflight')
        self.desktop_verified = self.mock(activation.installer, 'verify_desktop')
        self.state = self.mock(activation.universal, 'controller_state', return_value='absent')
        self.run = self.mock(activation.subprocess, 'run')

    def mock(self, module, name, **kwargs):
        p = patch.object(module, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def commands(self):
        return [c.args[0] for c in self.run.call_args_list]

    def test_fresh_activation_order(self):
        activation.activate(self.project, self.digest)
        calls = self.commands()
        self.assertEqual(len(calls), 3)
        self.assertIn('runtime-install', calls[0])
        self.assertIn('runtime-verify', calls[1])
        self.assertEqual(calls[2][-1], 'sync')
        self.desktop_verified.assert_called_once_with(self.project)
        for cmd in calls[:2]:
            self.assertIn(str(self.project), cmd)
            self.assertIn(self.digest, cmd)

    def test_existing_controller_only_verified(self):
        self.state.return_value = 'existing'
        activation.activate(self.project, self.digest)
        calls = self.commands()
        self.assertEqual(len(calls), 2)
        self.assertIn('runtime-verify', calls[0])
        self.assertEqual(calls[1][-1], 'sync')

    def test_foreign_controller_refused_before_desktop_sync(self):
        self.state.return_value = 'existing'
        self.run.side_effect = activation.subprocess.CalledProcessError(1, 'runtime-verify')
        with self.assertRaises(activation.subprocess.CalledProcessError):
            activation.activate(self.project, self.digest)
        self.assertEqual(len(self.commands()), 1)
        self.assertIn('runtime-verify', self.commands()[0])

    def test_invalid_candidate_refused(self):
        self.verify.side_effect = ValueError('invalid')
        with self.assertRaises(ValueError):
            activation.activate(self.project, self.digest)
        self.run.assert_not_called()
        self.desktop.assert_not_called()

    def test_launcher_conflict_refused(self):
        self.desktop.side_effect = ValueError('foreign launcher')
        with self.assertRaises(ValueError):
            activation.activate(self.project, self.digest)
        self.run.assert_not_called()

    def test_existing_profiles_refused_for_new_controller(self):
        (self.project/'data/profiles/demo').mkdir()
        with self.assertRaisesRegex(ValueError, 'empty profiles'):
            activation.activate(self.project, self.digest)
        self.run.assert_not_called()

    def test_root_install_failure_stops_chain(self):
        self.run.side_effect = activation.subprocess.CalledProcessError(1, 'runtime-install')
        with self.assertRaises(activation.subprocess.CalledProcessError):
            activation.activate(self.project, self.digest)
        self.assertEqual(len(self.commands()), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
