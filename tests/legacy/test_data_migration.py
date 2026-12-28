#!/usr/bin/env python3
"""Exercise byte-preserving staged data conversion; no host writes or services."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import data_migration as m

HERE=Path(__file__).resolve().parents[2]
CORE=HERE/'payload/app/core'
sys.path.insert(0,str(CORE))
spec=importlib.util.spec_from_file_location('cf_migration_profile',CORE/'profile.py')
model=importlib.util.module_from_spec(spec);spec.loader.exec_module(model)


class Migration(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory(prefix='cf-migration2-');self.addCleanup(td.cleanup)
        self.root=Path(td.name);self.project=self.root/'chosen';self.home=self.root/'home';self.config=self.home/'config'
        for path in (self.project,self.home,self.config):path.mkdir(mode=0o700)
        self.c=dict(name='demo',timezone='Europe/Warsaw',locale='en_US.UTF-8',browser_language='en-US',gateway_port=1103,proxy_id='a'*32)
        self.active=self.profile('profiles-v4/demo')
        self.archive=self.profile('archives-v4/demo--20261210T123456--'+'a'*12)
        self.catalogue=self.file(self.project/'proxy-catalog/catalog.json',b'{"example":"retained for validation"}\n')
        self.settings=self.file(self.config/'castom-firefox/language.json',b'{"language":"en"}\n')
        self.backup=self.file(self.project/'backups/old.cfbackup',b'opaque existing encrypted backup')
        self.stage=self.file(self.project/'v5.7/stage/manifest.json',b'{"previous":"keep"}\n')
        self.store=self.home/'.local/share/castom-firefox/flatpak'
        self.marker=self.file(self.project/'fresh-install.json',b'{"origin":"fresh"}\n')
        # Ensure top-level managed roots and ancestors are private irrespective of umask.
        for path in self.root.rglob('*'):
            if path.is_dir():path.chmod(0o700)

    def file(self,path,content):
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);path.write_bytes(content);path.chmod(0o600);return path

    def profile(self,rel):
        path=self.project/rel
        self.file(path/'config.json',(json.dumps(self.c)+'\n').encode())
        self.file(path/'sing-box-dns.json',(json.dumps(model.gateway(self.c))+'\n').encode())
        self.file(path/'home/firefox/user.js',model.preferences(self.c,self.project/'profiles-v4/demo/home').encode())
        self.file(path/'home/firefox/cookies.sqlite',b'cookie bytes')
        self.file(path/'home/Downloads/example',b'download bytes')
        self.file(path/'home/.cache/retained',b'cache bytes')
        return path

    def prepare(self):return m.stage_user_data(self.project,model,self.home,self.config)

    def unchanged(self):
        self.assertFalse((self.project/'data').exists())
        self.assertFalse(list(self.project.glob('.cf6-data-stage-*')))
        for path in (self.active,self.archive):
            self.assertEqual((path/'home/firefox/user.js').read_text(),model.preferences(self.c,self.project/'profiles-v4/demo/home'))
            self.assertEqual((path/'home/firefox/cookies.sqlite').read_bytes(),b'cookie bytes')

    def test_prepare_preserves_bytes_and_rewrites_only_managed_preferences(self):
        os.setxattr(self.active/'home/firefox/cookies.sqlite','user.cf-test',b'attribute')
        with self.prepare() as (staged,profiles,pending):
            self.assertEqual(set(profiles),{('profile','demo'),('archive',self.archive.name)})
            self.assertTrue(pending)
            self.assertFalse((staged/'flatpak').exists())
            self.assertFalse((staged/'state/install/layout.json').exists())
            for source,rel in ((self.active,'profiles/demo'),(self.archive,'archives/'+self.archive.name)):
                for name in ('config.json','sing-box-dns.json','home/firefox/cookies.sqlite','home/Downloads/example','home/.cache/retained'):
                    self.assertEqual((source/name).read_bytes(),(staged/rel/name).read_bytes())
                self.assertEqual((staged/rel/'home/firefox/user.js').read_text(),model.preferences(self.c,self.project/'data/profiles/demo/home'))
            self.assertEqual(os.getxattr(staged/'profiles/demo/home/firefox/cookies.sqlite','user.cf-test'),b'attribute')
            for source,rel in ((self.catalogue,'proxies/catalog.json'),(self.settings,'config/language.json'),(self.backup,'backups/old.cfbackup'),(self.stage,'state/updates/manifest.json'),(self.marker,'state/install/fresh-install.json')):
                self.assertEqual(source.read_bytes(),(staged/rel).read_bytes())
            self.assertEqual(staged.stat().st_mode&0o777,0o700)
        self.unchanged()

    def test_flatpak_stage_invoked_for_present_store(self):
        self.store.mkdir(mode=0o700,parents=True)
        self.file(self.store/'repo/config',b'fixture')
        def stage(source,target,mounts):
            self.assertEqual(source,self.store)
            target.mkdir(mode=0o700)
            self.file(target/'repo/config',b'verified fixture')
        with patch.object(m,'stage_store',side_effect=stage) as call:
            with self.prepare() as (staged,profiles,pending):
                self.assertEqual((staged/'flatpak/repo/config').read_bytes(),b'verified fixture')
                self.assertFalse((staged/'state/install/layout.json').exists())
            call.assert_called_once()
        self.assertEqual((self.store/'repo/config').read_bytes(),b'fixture')
        self.unchanged()

    def test_flatpak_failure_cleans_stage_only(self):
        self.store.mkdir(mode=0o700,parents=True)
        self.file(self.store/'repo/config',b'fixture')
        with patch.object(m,'stage_store',side_effect=ValueError('bad Flatpak store')):
            with self.assertRaisesRegex(ValueError,'bad Flatpak store'):
                with self.prepare():self.fail('failed migration yielded a stage')
        self.assertEqual((self.store/'repo/config').read_bytes(),b'fixture')
        self.unchanged()

    def test_old_creation_lock_is_not_published(self):
        old=self.file(self.project/'profiles-v4/.v4-create.lock',b'')
        with self.prepare() as (staged,profiles,pending):
            self.assertFalse((staged/'profiles/.v4-create.lock').exists())
            self.assertTrue(old.is_file())
        self.assertTrue(old.is_file())
        self.unchanged()

    def test_pending_edit_in_either_layout_is_refused(self):
        for name in ('.v51-edit-pending','.edit-pending'):
            marker=self.file(self.active/name,b'interrupted')
            with self.assertRaisesRegex(ValueError,'Interrupted profile edit'):
                with self.prepare():self.fail('unsafe source accepted')
            self.assertTrue(marker.exists());marker.unlink()
        self.unchanged()

    def test_cancel_does_not_change_source(self):
        with self.assertRaisesRegex(RuntimeError,'cancelled'):
            with self.prepare():raise RuntimeError('cancelled')
        self.unchanged()

    def test_refuse_symlink_and_hardlink(self):
        p=self.active/'home/firefox/link';p.symlink_to(self.backup)
        with self.assertRaises(ValueError):
            with self.prepare():self.fail('unsafe source accepted')
        p.unlink();os.link(self.backup,p)
        with self.assertRaisesRegex(ValueError,'Link or special'):
            with self.prepare():self.fail('hardlink accepted')
        p.unlink();self.unchanged()

    def test_refuse_changed_managed_preferences(self):
        prefs=self.active/'home/firefox/user.js';prefs.write_text('local edit')
        with self.assertRaisesRegex(ValueError,'Managed user.js differs'):
            with self.prepare():self.fail('modified preferences accepted')
        self.assertEqual(prefs.read_text(),'local edit');self.assertFalse(list(self.project.glob('.cf6-data-stage-*')))

    def test_existing_target_and_interrupted_deletion_block(self):
        target=self.project/'data';target.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError,'Existing data'):
            with self.prepare():self.fail('existing data accepted')
        target.rmdir();self.file(self.project/'deleted-v4/retained',b'retained')
        with self.assertRaisesRegex(ValueError,'Unsafe or ambiguous'):
            with self.prepare():self.fail('interrupted deletion accepted')
        self.unchanged()

    def test_copy_failure_removes_only_stage(self):
        with patch.object(m,'copy_verified',side_effect=OSError('simulated I/O failure')):
            with self.assertRaisesRegex(OSError,'simulated I/O'):
                with self.prepare():self.fail('failure swallowed')
        self.unchanged()


if __name__=='__main__':unittest.main(verbosity=2)
