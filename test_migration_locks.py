"""Offline lock tests; use temporary directories, never a live controller."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import migration_locks as locks


class Model:
    @staticmethod
    def name_check(name):
        return name


class Locks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.root.chmod(0o700)
        self.path = self.root/'lock'

    def test_contention_and_release(self):
        with locks.file_lock(self.path):
            with self.assertRaisesRegex(ValueError, 'Busy migration lock'):
                with locks.file_lock(self.path):
                    self.fail('Unexpected lock acquisition')
        with locks.file_lock(self.path):
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_exception_releases(self):
        with self.assertRaises(RuntimeError):
            with locks.file_lock(self.path):
                raise RuntimeError('injected')
        with locks.file_lock(self.path):
            pass

    def test_symlink(self):
        other = self.root/'other'
        other.write_text('keep')
        self.path.symlink_to(other)
        with self.assertRaises(OSError):
            with locks.file_lock(self.path):
                self.fail('Unsafe lock')
        self.assertEqual(other.read_text(), 'keep')

    def test_hardlink(self):
        self.path.touch(mode=0o600)
        os.link(self.path, self.root/'alias')
        with self.assertRaises(ValueError):
            with locks.file_lock(self.path):
                self.fail('Unsafe lock')

    def test_public_permissions(self):
        self.path.touch(mode=0o644)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            with locks.file_lock(self.path):
                self.fail('Unsafe lock')

    def test_fifo(self):
        os.mkfifo(self.path, 0o600)
        with self.assertRaises(ValueError):
            with locks.file_lock(self.path):
                self.fail('Unsafe lock')

    def test_inventory(self):
        profiles = self.root/locks.LEGACY_DIRECTORIES['profiles']
        archives = self.root/locks.LEGACY_DIRECTORIES['archives']
        for p in (profiles, archives, profiles/'us', archives/'de--20261211T123456--0123456789ab'):
            p.mkdir(mode=0o700)
        (profiles/locks.LEGACY_CREATION_LOCK).touch(mode=0o600)
        self.assertEqual(locks.profile_names(self.root, Model), ('de', 'us'))

    def test_missing_roots_not_created(self):
        self.assertEqual(locks.profile_names(self.root, Model), ())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_interrupted_profile_rejected(self):
        profiles = self.root/locks.LEGACY_DIRECTORIES['profiles']
        profiles.mkdir(mode=0o700)
        (profiles/'.profile-new-test').mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            locks.profile_names(self.root, Model)

    def test_symlink_profile_rejected(self):
        profiles = self.root/locks.LEGACY_DIRECTORIES['profiles']
        profiles.mkdir(mode=0o700)
        (profiles/'us').symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            locks.profile_names(self.root, Model)


if __name__ == '__main__':
    unittest.main(verbosity=2)
