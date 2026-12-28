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


    def test_replaced_inode_detected(self):
        with self.assertRaisesRegex(ValueError, 'replaced while held'):
            with locks.file_lock(self.path):
                self.path.rename(self.root/'old')
                self.path.touch(mode=0o600)

    @unittest.skipIf(os.getuid() == 0, 'Desktop user required')
    def test_complete_lock_set(self):
        project, runtime, paths = self.fixture()
        with patch.object(locks, 'runtime_directory', return_value=runtime), \
                patch.object(locks.migrate, 'idle') as idle:
            checked = []
            with locks.offline(project, Model, checked.append) as names:
                self.assertEqual(names, ('de', 'us'))
                for path in paths:
                    with self.assertRaisesRegex(ValueError, 'Busy migration lock'):
                        with locks.file_lock(path):
                            self.fail('Missing lock: ' + str(path))
            self.assertEqual(idle.call_count, 3)
            self.assertEqual(checked, ['de', 'us'] * 3)
        for path in paths:
            with locks.file_lock(path):
                pass

    @unittest.skipIf(os.getuid() == 0, 'Desktop user required')
    def test_late_contention_releases_earlier_locks(self):
        project, runtime, paths = self.fixture()
        with patch.object(locks, 'runtime_directory', return_value=runtime), \
                patch.object(locks.migrate, 'idle'):
            with locks.file_lock(paths[-1]):
                with self.assertRaisesRegex(ValueError, 'Busy migration lock'):
                    with locks.offline(project, Model, lambda name: None):
                        self.fail('Unexpected offline state')
                for path in paths[:-1]:
                    with locks.file_lock(path):
                        pass

    @unittest.skipIf(os.getuid() == 0, 'Desktop user required')
    def test_new_profile_detected_at_exit(self):
        project, runtime, paths = self.fixture()
        with patch.object(locks, 'runtime_directory', return_value=runtime), \
                patch.object(locks.migrate, 'idle'):
            with self.assertRaisesRegex(ValueError, 'Profile inventory changed'):
                with locks.offline(project, Model, lambda name: None):
                    (project/locks.LEGACY_DIRECTORIES['profiles']/'fr').mkdir(mode=0o700)
        for path in paths:
            with locks.file_lock(path):
                pass

    @unittest.skipIf(os.getuid() == 0, 'Desktop user required')
    def test_controller_failure_releases_locks(self):
        project, runtime, paths = self.fixture()
        def busy(name):
            raise ValueError('Controller busy')
        with patch.object(locks, 'runtime_directory', return_value=runtime), \
                patch.object(locks.migrate, 'idle'):
            with self.assertRaisesRegex(ValueError, 'Controller busy'):
                with locks.offline(project, Model, busy):
                    self.fail('Unexpected offline state')
        for path in paths[:3]:
            with locks.file_lock(path):
                pass

    def test_cutover_refused_without_barrier(self):
        with self.assertRaisesRegex(ValueError, 'Live cutover unavailable'):
            locks.require_cutover_barrier()

    def fixture(self):
        project = self.root/'project'
        runtime = self.root/'runtime'
        project.mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
        roots = {key: project/locks.LEGACY_DIRECTORIES[key]
                 for key in ('profiles', 'archives', 'proxies', 'dns')}
        for folder in roots.values():
            folder.mkdir(mode=0o700)
        (roots['profiles']/'us').mkdir(mode=0o700)
        (roots['archives']/'de--20261211T123456--0123456789ab').mkdir(mode=0o700)
        paths = [runtime/'castom-firefox-update.lock']
        for name in ('de', 'us'):
            folder = runtime/('castom-firefox4-' + name)
            folder.mkdir(mode=0o700)
            paths.extend(folder/leaf for leaf in ('session.lock', 'network.lock'))
        paths.extend((roots['proxies']/'catalog.lock', roots['dns']/'catalog.lock',
                      roots['profiles']/locks.LEGACY_CREATION_LOCK))
        return project, runtime, paths


if __name__ == '__main__':
    unittest.main(verbosity=2)
