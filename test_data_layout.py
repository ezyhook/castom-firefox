"""Metadata-only tests for the proposed project/data layout."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import data_layout as d


class Layout(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root/'arbitrary-project'
        self.project.mkdir(mode=0o700)
        self.home = self.root/'home'
        self.home.mkdir(mode=0o700)
        self.config = self.home/'custom-config'
        self.config.mkdir(mode=0o700)

    def rows(self, mounts=()):
        return d.inventory(self.project, self.home, self.config, mounts)

    def by_name(self, name, mounts=()):
        return next(row for row in self.rows(mounts)[0] if row[0].name == name)

    def directory(self, path):
        path.mkdir(mode=0o700, parents=True)
        path.chmod(0o700)
        return path

    def test_all_targets_below_project_data(self):
        rows, issues = self.rows()
        self.assertEqual(len(rows), 13)
        self.assertFalse(issues)
        self.assertTrue(all(row[0].new.is_relative_to(self.project/'data') for row in rows))
        self.assertEqual(len({row[0].new for row in rows}), len(rows))
        self.assertFalse((self.project/'data').exists())

    def test_legacy_profiles_and_custom_xdg(self):
        p = self.directory(self.project/'profiles-v4')
        secret = p/'sentinel'
        secret.write_text('leave unchanged')
        x = self.directory(self.config/'castom-firefox')/'language.json'
        x.write_text('{}'); x.chmod(0o600)
        self.assertTrue(self.by_name('profiles')[3].startswith('RELOCATE'))
        self.assertEqual(self.by_name('language.json')[0].old, x)
        self.assertEqual(secret.read_text(), 'leave unchanged')
        self.assertFalse((self.project/'data').exists())

    def test_legacy_target_conflict(self):
        self.directory(self.project/'profiles-v4')
        self.directory(self.project/'data/profiles')
        self.assertTrue(self.by_name('profiles')[3].startswith('CONFLICT'))

    def test_target_only_not_migration_proof(self):
        self.directory(self.project/'data/profiles')
        self.assertTrue(self.by_name('profiles')[3].startswith('TARGET EXISTS'))

    def test_symlink_leaf_and_parent(self):
        other = self.directory(self.root/'other')
        (self.project/'profiles-v4').symlink_to(other, target_is_directory=True)
        (self.project/'data').symlink_to(other, target_is_directory=True)
        self.assertTrue(self.by_name('profiles')[3].startswith('BLOCKED'))
        self.assertTrue(self.rows()[1])
        self.assertFalse(any(other.iterdir()))

    def test_insecure_permissions_and_wrong_type(self):
        p = self.directory(self.project/'profiles-v4'); p.chmod(0o775)
        (self.project/'archives-v4').write_text('not a directory')
        self.assertIn('group/other', self.by_name('profiles')[1])
        self.assertIn('wrong file type', self.by_name('archives')[1])

    def test_mount_blocks_even_same_device(self):
        p = self.directory(self.project/'profiles-v4')
        mount = self.directory(p/'one')
        self.assertIn('mounted filesystem', self.by_name('profiles', (mount,))[1])

    def test_different_filesystem_copy_required(self):
        store = self.directory(self.home/'.local/share/castom-firefox/flatpak')
        with patch.object(d, 'existing_device', side_effect=lambda p: 2 if p == store else 1):
            self.assertEqual(self.by_name('flatpak')[3], 'COPY-VERIFY')

    def test_retained_deleted_data_requires_review(self):
        p = self.directory(self.project/'deleted-v4')
        (p/'retained').write_text('data')
        self.assertTrue(any(name == 'deletion-stage' for name, _ in self.rows()[1]))
        self.assertTrue((p/'retained').exists())

    def test_report_does_not_read_config_or_create_data(self):
        p = self.directory(self.project/'proxy-catalog')/'catalog.json'
        p.write_text('PRIVATE-CONTENT'); p.chmod(0o600)
        with patch.object(d, 'inventory', return_value=self.rows()), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(d.report(self.project))
        self.assertNotIn('PRIVATE-CONTENT', out.getvalue())
        self.assertFalse((self.project/'data').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
