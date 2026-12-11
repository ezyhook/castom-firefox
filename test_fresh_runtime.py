"""Fresh runtime preparation tests; synthetic ELF, no execution or root writes."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import fresh_layout
import fresh_runtime as runtime


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshRuntime(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.project = self.root/'candidate'
        self.paths = fresh_layout.stage_project(self.project)
        self.binary = self.root/'sing-box'
        elf = bytearray(128)
        elf[:6] = b'\x7fELF\x02\x01'
        elf[18:20] = b'\x3e\x00'
        self.binary.write_bytes(elf)
        self.binary.chmod(0o600)
        self.digest = hashlib.sha256(elf).hexdigest()
        self.offline = Mock()
        self.offline.version.return_value = 'fixture'
        p = patch.object(runtime, 'sandbox', return_value=self.offline)
        p.start()
        self.addCleanup(p.stop)

    def test_shared_binary(self):
        record, version = runtime.prepare(self.project, self.binary, self.digest)
        self.assertEqual(version, 'fixture')
        self.assertEqual(record['active'], self.digest)
        self.assertIsNone(record['previous'])
        target = self.paths.directory('bin')/self.digest
        self.assertEqual(target.read_bytes(), self.binary.read_bytes())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(target.parent.iterdir()), [target])
        self.assertEqual(list(self.paths.directory('profiles').iterdir()), [])
        self.assertEqual(list(self.paths.directory('update-stage').iterdir()), [])
        self.offline.version.assert_called_once()
        self.offline.run.assert_called_once()

    def test_repeat_exact_preparation(self):
        first, _ = runtime.prepare(self.project, self.binary, self.digest)
        second, _ = runtime.prepare(self.project, self.binary, self.digest)
        self.assertEqual(first, second)
        self.assertEqual(len(list(self.paths.directory('bin').iterdir())), 1)

    def test_wrong_digest(self):
        with self.assertRaises(ValueError):
            runtime.prepare(self.project, self.binary, 'a'*64)
        self.offline.version.assert_not_called()
        self.assertEqual(list(self.paths.directory('bin').iterdir()), [])

    def test_nonempty_profiles_refused(self):
        (self.paths.directory('profiles')/'demo').mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'empty profiles'):
            runtime.prepare(self.project, self.binary, self.digest)
        self.offline.version.assert_not_called()

    def test_sandbox_failure(self):
        self.offline.run.side_effect = ValueError('injected')
        with self.assertRaisesRegex(ValueError, 'injected'):
            runtime.prepare(self.project, self.binary, self.digest)
        self.assertEqual(list(self.paths.directory('bin').iterdir()), [])
        self.assertEqual(list(self.paths.directory('update-stage').iterdir()), [])

    def test_corrupt_persistent_artifact_refused(self):
        runtime.prepare(self.project, self.binary, self.digest)
        target = self.paths.directory('bin')/self.digest
        target.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            runtime.prepare(self.project, self.binary, self.digest)
        self.assertEqual(target.read_bytes(), b'changed')


if __name__ == '__main__':
    unittest.main(verbosity=2)
