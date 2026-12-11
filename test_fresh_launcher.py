"""Negative launcher integration tests: no browser or network changes."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import fresh_layout


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshLauncher(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='cf-launcher-')
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name).resolve()/'candidate'
        fresh_layout.stage_project(self.project)
        self.launcher = self.project/'app/core/launch-netns.sh'
        self.current = os.readlink('/proc/self/ns/net')
        self.env = dict(os.environ, PATH='/usr/bin:/bin')
        for key in ('CASTOM_HOST_NETNS', 'CASTOM_EXPECTED_NETNS', 'BASH_ENV', 'ENV'):
            self.env.pop(key, None)

    def rejected(self, expected, **variables):
        result = subprocess.run(['/usr/bin/bash', str(self.launcher), 'missing'],
                                env=dict(self.env, **variables),
                                text=True, capture_output=True, timeout=10)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn(expected, output)
        self.assertNotIn('START FIREFOX', output)
        self.assertNotIn('Profile missing', output)
        self.assertFalse(any((self.project/'data/profiles').iterdir()))

    def test_missing_host_namespace(self):
        self.rejected('Missing host namespace')

    def test_missing_target_namespace(self):
        self.rejected('Missing target namespace', CASTOM_HOST_NETNS=self.current)

    def test_host_namespace_refused(self):
        self.rejected('outside the expected NetNS',
                      CASTOM_HOST_NETNS=self.current,
                      CASTOM_EXPECTED_NETNS=self.current)

    def test_wrong_target_namespace_refused(self):
        self.rejected('outside the expected NetNS',
                      CASTOM_HOST_NETNS=self.current,
                      CASTOM_EXPECTED_NETNS='net:[0]')


if __name__ == '__main__':
    unittest.main(verbosity=2)
