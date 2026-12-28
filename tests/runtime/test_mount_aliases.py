"""Portable mount-coordinate and gateway visibility checks; no host mounts."""
import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import runtime_stage as stage

HERE = Path(__file__).resolve().parents[2]


def load_daemon():
    with tempfile.TemporaryDirectory(prefix='cf-mount-model-') as name:
        folder = Path(name)
        for file in ('daemon.py', 'dns_settings.py'):
            shutil.copyfile(stage.source(file), folder/file)
        spec = importlib.util.spec_from_file_location('cf_mount_daemon', folder/'daemon.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


D = load_daemon()
ROOT = '1 0 8:1 / / rw - ext4 /dev/root rw\n'


def table(*rows):
    return D.mount_table(ROOT + '\n'.join(rows) + '\n' if rows else ROOT)


def plan(roots, mounts):
    return set(map(str, D.mask_plan(set(map(Path, roots)), mounts)))


class MountAliases(unittest.TestCase):
    def test_normal_root_filesystem(self):
        self.assertEqual(plan(['/home/alice', '/srv/project'], table()),
                         {'/home/alice', '/srv/project'})

    def test_bind_alias_on_root_filesystem(self):
        mounts = table('2 1 8:1 /home/alice /srv/alias rw - ext4 /dev/root rw',
                       '3 1 8:1 / /media/root-alias rw - ext4 /dev/root rw')
        self.assertEqual(plan(['/home/alice'], mounts),
                         {'/home/alice', '/srv/alias', '/media/root-alias/home/alice'})

    def test_separate_disk_and_subtree_bind(self):
        mounts = table('2 1 8:2 / /storage/private rw - ext4 /dev/data rw',
                       '3 1 8:2 /alice /home/alice rw - ext4 /dev/data rw',
                       '4 1 8:2 /alice/browser /srv/project rw - ext4 /dev/data rw')
        self.assertEqual(plan(['/home/alice', '/srv/project'], mounts),
                         {'/home/alice', '/srv/project', '/storage/private'})

    def test_nested_mount_with_another_alias(self):
        mounts = table('2 1 8:2 /private /home/alice/profile rw - ext4 /dev/data rw',
                       '3 1 8:2 /private/cookies /srv/cookies rw - ext4 /dev/data rw')
        self.assertEqual(plan(['/home/alice'], mounts), {'/home/alice', '/srv/cookies'})

    def test_underlying_mount_is_not_forgotten(self):
        mounts = table('2 1 8:2 / /home rw - ext4 /dev/data rw',
                       '3 1 8:1 /home/alice /srv/old-home rw - ext4 /dev/root rw')
        self.assertIn('/srv/old-home', plan(['/home/alice'], mounts))

    def test_btrfs_subvolume_device_numbers(self):
        mounts = D.mount_table('1 0 0:40 /@ / rw - btrfs /dev/crypt rw\n'
                               '2 1 0:41 /@home /home rw - btrfs /dev/crypt rw\n'
                               '3 1 0:42 / /storage/all rw - btrfs /dev/crypt rw\n')
        self.assertIn('/storage/all/@home/alice', plan(['/home/alice'], mounts))
        self.assertNotIn('/', plan(['/home/alice'], mounts))

    def test_unrelated_filesystem_same_root_coordinate(self):
        mounts = table('2 1 8:2 /home/alice /srv/unrelated rw - ext4 /dev/other rw')
        self.assertEqual(plan(['/home/alice'], mounts), {'/home/alice'})

    def test_required_system_path_overlap_refused(self):
        mounts = table('2 1 8:1 /home/alice /usr rw - ext4 /dev/root rw')
        with self.assertRaisesRegex(ValueError, 'overlaps required system paths'):
            plan(['/home/alice'], mounts)

    def test_escaped_mount_path_is_parsed_but_refused_as_mask(self):
        mounts = table(r'2 1 8:1 /home/alice /srv/my\040alias rw - ext4 /dev/root rw')
        self.assertEqual(mounts[1].point, Path('/srv/my alias'))
        with self.assertRaisesRegex(ValueError, 'Unsupported private mount path'):
            plan(['/home/alice'], mounts)

    def test_namespace_handles_preserve_mount_ids_and_do_not_break_private_masks(self):
        mounts = table('2 1 8:2 / /mnt/home rw - ext4 /dev/crypt rw',
                       '3 1 0:4 net:[4026533578] /run/netns/castom-firefox4-demo rw - nsfs nsfs rw',
                       '4 1 0:4 net:[4026533578] /run/netns/castom-firefox4-demo rw - nsfs nsfs rw',
                       '5 1 0:4 mnt:[4026533579] /run/snapd/ns/example.mnt rw - nsfs nsfs rw')
        self.assertEqual({m.id for m in mounts}, {1,2,3,4,5})
        self.assertEqual(mounts[2].root, Path('net:[4026533578]'))
        self.assertEqual(plan(['/mnt/home/alice'], mounts), {'/mnt/home'})
        self.assertTrue(D.same_filesystem(mounts[2], mounts[3]))
        self.assertFalse(D.same_filesystem(mounts[2], mounts[4]))

    def test_private_namespace_handle_alias_is_not_ignored(self):
        mounts = table('2 1 0:4 net:[4026533578] /home/alice/private-net rw - nsfs nsfs rw',
                       '3 1 0:4 net:[4026533578] /srv/alias rw - nsfs nsfs rw',
                       '4 1 0:4 net:[4026533579] /srv/unrelated rw - nsfs nsfs rw')
        self.assertEqual(plan(['/home/alice'], mounts), {'/home/alice', '/srv/alias'})

    def test_only_recognized_nsfs_handles_may_have_non_path_roots(self):
        for row in ('2 1 8:1 net:[123] /srv/alias rw - ext4 /dev/root rw',
                    '2 1 0:4 net:[bad] /srv/alias rw - nsfs nsfs rw',
                    '2 1 0:4 net:[123] relative rw - nsfs nsfs rw',
                    '2 1 0:4 ../net:[123] /srv/alias rw - nsfs nsfs rw'):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, 'Invalid mount coordinate'):
                table(row)

    def test_invalid_mount_table_refused(self):
        for text in ('', '1 0 8:1 /relative / rw ext4 /dev/root rw',
                     '1 0 bad / / rw - ext4 /dev/root rw', ROOT+ROOT):
            with self.subTest(text=text), self.assertRaises(ValueError):
                D.mount_table(text)

    def test_private_alias_remaining_only_inside_gateway(self):
        host = table('2 1 8:2 /private /home/alice rw - ext4 /dev/data rw')
        guest = table('8 1 8:2 /private/cookies /srv/retained rw - ext4 /dev/data rw')
        regions = D.private_regions({Path('/home/alice')}, host)
        self.assertEqual(D.alias_candidates(regions, guest)[Path('/srv/retained')], {8})

    def test_live_mount_id_is_in_kernel_table(self):
        identifier = D.visible_mount_id(Path('/proc/self/root/tmp'))
        self.assertIn(identifier, {mount.id for mount in D.mount_table()})
        self.assertIsNone(D.visible_mount_id(Path('/proc/self/root/definitely-no-cf-test-path')))

    def test_gateway_visibility_check_refuses_unmasked_alias(self):
        host = table('2 1 8:2 /private /home/alice rw - ext4 /dev/data rw')
        guest = table('8 1 8:2 /private /srv/retained rw - ext4 /dev/data rw')
        roots = {Path('/home/alice')}
        regions = D.private_regions(roots, host)
        def visible(p):
            return 8 if str(p).endswith('/srv/retained') else None
        with patch.object(D.os, 'readlink', side_effect=['mnt:[2]', 'mnt:[1]']), \
             patch.object(D, 'protected_roots', return_value=roots), \
             patch.object(D, 'mount_table', side_effect=[host, guest]), \
             patch.object(Path, 'read_text', return_value='fixture'), \
             patch.object(D, 'visible_mount_id', side_effect=visible):
            with self.assertRaisesRegex(ValueError, 'Private mount still visible'):
                D.verify_private_paths(12345, '/home/alice', '/home/alice/project', regions)

    def test_original_region_remains_protected_after_host_unmount(self):
        original = table('2 1 8:2 /private /home/alice rw - ext4 /dev/data rw')
        host = table()
        guest = table('8 1 8:2 /private /srv/retained rw - ext4 /dev/data rw')
        roots = {Path('/home/alice')}
        regions = D.private_regions(roots, original)
        def visible(p):
            return 8 if str(p).endswith('/srv/retained') else None
        with patch.object(D.os, 'readlink', side_effect=['mnt:[2]', 'mnt:[1]']), \
             patch.object(D, 'protected_roots', return_value=roots), \
             patch.object(D, 'mount_table', side_effect=[host, guest]), \
             patch.object(Path, 'read_text', return_value='fixture'), \
             patch.object(D, 'visible_mount_id', side_effect=visible):
            with self.assertRaisesRegex(ValueError, 'Private mount still visible'):
                D.verify_private_paths(12345, '/home/alice', '/home/alice/project', regions)

    def test_masked_alias_accepted(self):
        host = table('2 1 8:2 /private /home/alice rw - ext4 /dev/data rw')
        guest = table('8 1 8:2 /private /srv/retained rw - ext4 /dev/data rw',
                      '9 8 0:80 /inaccessible /srv/retained ro - tmpfs tmpfs ro')
        roots = {Path('/home/alice')}
        regions = D.private_regions(roots, host)
        def visible(p):
            return 9 if str(p).endswith('/srv/retained') else None
        with patch.object(D.os, 'readlink', side_effect=['mnt:[2]', 'mnt:[1]', 'mnt:[2]']), \
             patch.object(D, 'protected_roots', return_value=roots), \
             patch.object(D, 'mount_table', side_effect=[host, guest, host, guest]), \
             patch.object(Path, 'read_text', return_value='fixture'), \
             patch.object(D, 'visible_mount_id', side_effect=visible), \
             patch.object(D, 'mask_plan', return_value=()):
            D.verify_private_paths(12345, '/home/alice', '/home/alice/project', regions)

    def test_changed_topology_refused(self):
        host = table()
        guest = table()
        changed = table('2 1 8:2 / /other rw - ext4 /dev/data rw')
        roots = {Path('/home/alice')}
        reads = ['mnt:[2]', 'mnt:[1]', 'mnt:[2]'] + ['mnt:[2]','mnt:[2]'] * (D.MOUNT_AUDIT_ATTEMPTS-1)
        with patch.object(D.os, 'readlink', side_effect=reads), \
             patch.object(D, 'protected_roots', return_value=roots), \
             patch.object(D, 'mount_table', side_effect=[host, guest, changed, guest]*D.MOUNT_AUDIT_ATTEMPTS) as snapshots, \
             patch.object(Path, 'read_text', return_value='fixture'), \
             patch.object(D, 'visible_mount_id', return_value=None), \
             patch.object(D, 'mask_plan', return_value=()) as masks, \
             patch.object(D.time,'sleep') as delay:
            with self.assertRaisesRegex(ValueError, 'Mount topology changed'):
                D.verify_private_paths(12345, '/home/alice', '/home/alice/project', set())
            self.assertEqual(snapshots.call_count,4*D.MOUNT_AUDIT_ATTEMPTS)
            self.assertEqual(masks.call_count,D.MOUNT_AUDIT_ATTEMPTS)
            self.assertEqual(delay.call_count,D.MOUNT_AUDIT_ATTEMPTS-1)

    def test_netns_mount_churn_retries_complete_proof(self):
        host = guest = table()
        changed = table('2 1 0:4 net:[123] /run/netns/disposable rw - nsfs nsfs rw')
        roots = {Path('/home/alice')}
        with patch.object(D.os,'readlink',side_effect=['mnt:[2]','mnt:[1]','mnt:[2]','mnt:[2]','mnt:[2]']), \
             patch.object(D,'protected_roots',return_value=roots) as roots_check, \
             patch.object(D,'mount_table',side_effect=[host,guest,changed,guest,changed,guest,changed,guest]), \
             patch.object(Path,'read_text',return_value='fixture'), \
             patch.object(D,'visible_mount_id',return_value=None), \
             patch.object(D,'mask_plan',return_value=()) as masks, \
             patch.object(D.time,'sleep') as delay:
            D.verify_private_paths(12345,'/home/alice','/home/alice/project',set())
            self.assertEqual(roots_check.call_count,2)
            self.assertEqual(masks.call_count,2)
            delay.assert_called_once()

    def test_guest_mount_churn_and_new_alias_refused_after_retry(self):
        root = Path('/home/alice')
        host = table('2 1 8:2 /private /home/alice rw - ext4 /dev/data rw')
        guest = table()
        exposed = table('8 1 8:2 /private /srv/retained rw - ext4 /dev/data rw')
        with patch.object(D.os,'readlink',side_effect=['mnt:[2]','mnt:[1]','mnt:[2]','mnt:[2]']), \
             patch.object(D,'protected_roots',return_value={root}), \
             patch.object(D,'mount_table',side_effect=[host,guest,host,exposed,host,exposed]), \
             patch.object(Path,'read_text',return_value='fixture'), \
             patch.object(D,'visible_mount_id',side_effect=lambda p:8 if str(p).endswith('/srv/retained') else None), \
             patch.object(D,'mask_plan',return_value=()), \
             patch.object(D.time,'sleep') as delay:
            with self.assertRaisesRegex(ValueError,'Private mount still visible'):
                D.verify_private_paths(12345,'/home/alice','/home/alice/project',set())
            delay.assert_called_once()

    def test_changed_namespace_never_retried(self):
        host = guest = table()
        with patch.object(D.os,'readlink',side_effect=['mnt:[2]','mnt:[1]','mnt:[3]']), \
             patch.object(D,'protected_roots',return_value={Path('/home/alice')}), \
             patch.object(D,'mount_table',side_effect=[host,guest]), \
             patch.object(Path,'read_text',return_value='fixture'), \
             patch.object(D,'visible_mount_id',return_value=None), \
             patch.object(D,'mask_plan',return_value=()), \
             patch.object(D.time,'sleep') as delay:
            with self.assertRaisesRegex(ValueError,'Mount namespace changed'):
                D.verify_private_paths(12345,'/home/alice','/home/alice/project',set())
            delay.assert_not_called()

    def test_shared_mount_namespace_refused(self):
        with patch.object(D.os, 'readlink', return_value='mnt:[1]'):
            with self.assertRaisesRegex(ValueError, 'Private mount namespace not confirmed'):
                D.verify_private_paths(12345, '/home/alice', '/home/alice/project', set())


if __name__ == '__main__':
    unittest.main(verbosity=2)
