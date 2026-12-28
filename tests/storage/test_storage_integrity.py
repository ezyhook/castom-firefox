"""Regressions for production storage and credential publication, without a real Keyring."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

APP = Path(__file__).resolve().parents[2]/'payload/app'
sys.path[:0] = [str(APP/folder) for folder in ('core','storage','transfer','updates')]
import backend
import backup
import manage
import proxies
import transfer


class MemoryKeys:
    def __init__(self):
        self.values = {}

    def put(self, key, value):
        self.values[key] = value

    def get(self, key):
        return self.values[key]

    def clear(self, key):
        self.values.pop(key, None)


class StorageIntegrity(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='cf-storage-integrity-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.keys = MemoryKeys()
        self.cat = proxies.Catalogue(self.root/'proxies', self.keys)
        self.fields = dict(name='Example', kind='SOCKS5', host='127.0.0.1',
                           port=1096, auth=True)

    def saved(self):
        ident, warning = self.cat.save(None, self.fields, 'old', 'old-password')
        self.assertFalse(warning)
        return ident, self.cat.read()[ident]['secret_id']

    def test_keyring_retirement_waits_for_confirmed_directory_sync(self):
        ident, old = self.saved()
        real_sync = proxies.sync_directory
        events = []
        def synced(path):
            current = self.cat.read()[ident]['secret_id']
            self.assertNotEqual(current, old)
            self.assertIn(old, self.keys.values)
            self.assertIn(current, self.keys.values)
            real_sync(path)
            events.append('synced')
        real_clear = self.keys.clear
        def cleared(key):
            self.assertEqual(events, ['synced'])
            real_clear(key)
        with patch.object(proxies,'sync_directory',side_effect=synced), \
             patch.object(self.keys,'clear',side_effect=cleared):
            self.cat.save(ident,self.fields,'new','new-password')
        self.assertNotIn(old,self.keys.values)
        self.assertEqual(self.keys.get(self.cat.read()[ident]['secret_id'])['user'],'new')

    def test_directory_sync_failure_preserves_both_credentials(self):
        ident, old = self.saved()
        with patch.object(proxies,'sync_directory',side_effect=OSError('simulated fsync failure')):
            with self.assertRaises(proxies.CatalogueDurabilityError):
                self.cat.save(ident,self.fields,'new','new-password')
        new = self.cat.read()[ident]['secret_id']
        self.assertNotEqual(new,old)
        self.assertEqual(set(self.keys.values),{old,new})

    def test_delete_sync_failure_preserves_old_credential(self):
        ident, old = self.saved()
        with patch.object(proxies,'sync_directory',side_effect=OSError('simulated fsync failure')):
            with self.assertRaises(proxies.CatalogueDurabilityError):
                self.cat.delete(ident)
        self.assertEqual(self.cat.read(),{})
        self.assertIn(old,self.keys.values)

    def test_replace_failure_rolls_back_only_fresh_key(self):
        ident, old = self.saved()
        before = self.cat.read()
        with patch.object(proxies.os,'replace',side_effect=OSError('simulated replace failure')):
            with self.assertRaises(OSError):
                self.cat.save(ident,self.fields,'new','new-password')
        self.assertEqual(self.cat.read(),before)
        self.assertEqual(set(self.keys.values),{old})

    def test_shared_secret_reference_refused_without_keyring_mutation(self):
        ident, old = self.saved()
        data = self.cat.read()
        data['a'*32] = dict(data[ident], name='Second')
        self.cat.write(data)
        before = (self.cat.root/'catalog.json').read_bytes()
        with patch.object(self.keys,'clear') as clear, patch.object(self.keys,'put') as put:
            with self.assertRaisesRegex(ValueError,'Keyring'):
                self.cat.delete(ident)
            with self.assertRaisesRegex(ValueError,'Keyring'):
                self.cat.save(ident,self.fields,'new','new-password')
            clear.assert_not_called()
            put.assert_not_called()
        self.assertEqual((self.cat.root/'catalog.json').read_bytes(),before)
        self.assertIn(old,self.keys.values)

    def archive(self, entries, duplicate=False):
        result = io.BytesIO()
        records = {}
        with tarfile.open(fileobj=result,mode='w') as archive:
            for name,value in entries:
                member = tarfile.TarInfo(name)
                if value is None:
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
                    records[name] = {'type':'dir'}
                else:
                    member.size = len(value)
                    archive.addfile(member,io.BytesIO(value))
                    records[name] = {'type':'file','size':len(value),
                                     'sha256':hashlib.sha256(value).hexdigest()}
            manifest = dict(format=backup.FORMAT_V2, layout=2, created='2026-12-27T00:00:00+00:00',
                            project='/test', uid=os.getuid(), cache_excluded=True,
                            downloads_included=True, keyring_included=False,
                            components=None, entries=records)
            raw = json.dumps(manifest).encode()
            if duplicate:
                raw = b'{"format":"ambiguous",'+raw[1:]
            member = tarfile.TarInfo(backup.MANIFEST)
            member.size = len(raw)
            archive.addfile(member,io.BytesIO(raw))
        result.seek(0)
        return result

    def test_file_ancestor_rejected_in_both_tar_orders(self):
        entries = [('profiles-v4/demo/home/file',b'child'),
                   ('profiles-v4/demo/home',b'parent')]
        for ordered in (entries, entries[::-1]):
            with self.subTest(order=ordered):
                with self.assertRaisesRegex(ValueError,'File used as directory'):
                    backup.scan_tar(self.archive(ordered))
                with self.assertRaisesRegex(ValueError,'File used as directory'):
                    backup.scan_tar(self.archive(ordered),self.root,select='settings')

    def test_valid_explicit_and_implicit_directories_remain_supported(self):
        entries = [('profiles-v4/demo/home/file',b'data'),
                   ('profiles-v4/demo/home',None),('settings/state.json',b'{}')]
        manifest = backup.scan_tar(self.archive(entries),self.root)
        self.assertEqual((self.root/'profiles-v4/demo/home/file').read_bytes(),b'data')
        self.assertEqual((self.root/'settings/state.json').read_bytes(),b'{}')
        self.assertEqual(len(manifest['entries']),3)

    def test_manifest_duplicate_rejected(self):
        with self.assertRaisesRegex(ValueError,'Duplicate manifest field'):
            backup.scan_tar(self.archive([('settings/state.json',b'{}')],duplicate=True))

    def test_null_manifest_cannot_hide_a_second_manifest(self):
        valid = self.archive([('settings/state.json',b'{}')])
        stream = io.BytesIO()
        with tarfile.open(fileobj=valid,mode='r') as source, \
             tarfile.open(fileobj=stream,mode='w') as archive:
            marker = tarfile.TarInfo(backup.MANIFEST)
            marker.size = 4
            archive.addfile(marker,io.BytesIO(b'null'))
            for member in source:
                with source.extractfile(member) as content:
                    archive.addfile(member,content)
        stream.seek(0)
        with self.assertRaisesRegex(ValueError,'Invalid manifest'):
            backup.scan_tar(stream)

    def test_import_checks_both_interrupted_edit_markers(self):
        model = manage.model()
        source = self.root/'source'; home = source/'home'
        (home/'firefox').mkdir(parents=True)
        config = dict(name='demo',timezone='Europe/Warsaw',locale='en_US.UTF-8',
                      browser_language='en-US',gateway_port=1102,proxy_id='c'*32)
        manifest = dict(format=backup.FORMAT_V2,layout=2,project='/old')
        oldhome = backup.snapshot_home(manifest,'demo')
        model.write_json(source/'config.json',config)
        model.write_json(source/'sing-box-dns.json',model.gateway(config))
        (home/'firefox/user.js').write_text(model.preferences(config,oldhome))
        self.assertEqual(transfer.source_config(model,source,'demo',manifest),config)
        for name in ('.edit-pending',manage.LEGACY_EDIT_MARKER):
            marker=source/name
            # A dangling symlink is also a pending marker, not absence.
            marker.symlink_to('missing')
            try:
                with self.assertRaisesRegex(ValueError,'Interrupted edit'):
                    transfer.source_config(model,source,'demo',manifest)
            finally:
                marker.unlink()

    def test_profile_lock_type_and_link_count(self):
        path = self.root/'lock'
        with manage.lock(path):
            self.assertTrue(stat.S_ISREG(path.stat().st_mode))
        alias = self.root/'alias'
        os.link(path,alias)
        with self.assertRaisesRegex(ValueError,'Unsafe profile lock'):
            with manage.lock(path):
                self.fail('hard-linked lock accepted')
        alias.unlink()
        path.unlink()
        os.mkfifo(path,0o600)
        with self.assertRaisesRegex(ValueError,'Unsafe profile lock'):
            with manage.lock(path):
                self.fail('FIFO lock accepted')

    def test_session_inspection_does_not_open_fifo_or_symlink(self):
        runtime = self.root/'runtime'; directory = runtime/'castom-firefox4-demo'
        directory.mkdir(parents=True)
        path = directory/'session.lock'
        os.mkfifo(path,0o600)
        code = ("import sys; sys.path.insert(0,sys.argv[1]); "
                "import backend; print(backend.session_state('demo'))")
        result = subprocess.run([sys.executable,'-B','-c',code,str(APP/'core')],
                                env=dict(os.environ,XDG_RUNTIME_DIR=str(runtime)),
                                capture_output=True,text=True,timeout=5,check=True)
        self.assertEqual(result.stdout.strip(),'unknown')
        path.unlink()
        path.symlink_to('missing')
        with patch.dict(os.environ,XDG_RUNTIME_DIR=str(runtime)):
            self.assertEqual(backend.session_state('demo'),'unknown')


if __name__ == '__main__':
    unittest.main(verbosity=2)
