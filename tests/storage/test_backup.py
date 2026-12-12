import contextlib,hashlib,io,json,os,shutil,tarfile,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import backup as b
import install_v58 as installer

PW='testing-strong-password-58'
REAL_SOURCES=b.sources

class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve();self.project=self.root/'project';self.project.mkdir(mode=0o700);self.data=self.project/'profiles-v4/demo';self.data.mkdir(parents=True,mode=0o700);(self.data/'home/firefox').mkdir(parents=True);(self.data/'home/firefox/places.sqlite').write_bytes(b'data\x00'*1000);(self.data/'home/firefox/cache2').mkdir();(self.data/'home/firefox/cache2/temp').write_text('cache');(self.data/'home/firefox/lock').symlink_to('dead-lock');(self.data/'home/Downloads').mkdir();(self.data/'home/Downloads/example.txt').write_text('download');self.archive=self.root/'test.cfbackup'
        self.stack=contextlib.ExitStack();self.stack.enter_context(patch.object(b,'PROJECT',self.project));self.stack.enter_context(patch.object(b,'offline',return_value=contextlib.nullcontext([('profiles-v4','demo','demo')])));self.stack.enter_context(patch.object(b.m,'verified_files',return_value={}));self.stack.enter_context(patch.object(b,'sources',side_effect=lambda *a,**kw:iter([(self.data,'profiles-v4/demo')])));self.addCleanup(self.stack.close);self.addCleanup(self.tmp.cleanup)
    def make(self,**kw):return b.create(self.archive,PW,**kw)
    def test_roundtrip(self):
        r=self.make();self.assertEqual(r,b.read_snapshot(self.archive,PW));self.assertNotIn(b'download',self.archive.read_bytes());self.assertNotIn('profiles-v4/demo/home/firefox/cache2',r['entries']);self.assertNotIn('profiles-v4/demo/home/firefox/lock',r['entries']);out=self.root/'restored';b.extract(self.archive,PW,out);self.assertEqual((out/'profiles-v4/demo/home/firefox/places.sqlite').read_bytes(),b'data\x00'*1000);self.assertEqual(out.stat().st_mode&0o777,0o700)
    def test_wrong_password(self):
        self.make();out=self.root/'bad'
        with self.assertRaises((ValueError,tarfile.TarError,OSError)):b.extract(self.archive,'incorrect-password',out)
        self.assertFalse(out.exists());self.assertFalse(list(self.root.glob('.cf-extract-*')))
    def test_tamper(self):
        self.make();v=bytearray(self.archive.read_bytes());v[len(v)//2]^=1;self.archive.write_bytes(v);out=self.root/'bad'
        with self.assertRaises((ValueError,tarfile.TarError,OSError)):b.extract(self.archive,PW,out)
        self.assertFalse(out.exists())
    def test_truncate(self):
        self.make();self.archive.write_bytes(self.archive.read_bytes()[:-30]);
        with self.assertRaises((ValueError,tarfile.TarError,OSError)):b.read_snapshot(self.archive,PW)
    def test_existing_destination(self):
        self.make();before=self.archive.read_bytes()
        with self.assertRaises(ValueError):self.make()
        self.assertEqual(self.archive.read_bytes(),before);out=self.root/'exists';out.mkdir()
        with self.assertRaises(ValueError):b.extract(self.archive,PW,out)
    def test_symlink_refused(self):
        (self.data/'link').symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):self.make()
        self.assertFalse(self.archive.exists());self.assertFalse(list(self.root.glob('.cf-backup-*')))
    def test_no_downloads(self):
        r=self.make(downloads=False);self.assertFalse(any('/Downloads' in s for s in r['entries']))
    def test_cache_option(self):
        r=self.make(cache=False);self.assertIn('profiles-v4/demo/home/firefox/cache2/temp',r['entries'])
    def test_password_rules(self):
        for pw in ('short','x'*12+'\n','x'*513):
            with self.assertRaises(ValueError):b.password_bytes(pw)
    def test_path_rules(self):
        for s in ('/etc/passwd','../a','profiles-v4/../a','profiles-v4//a','profiles-v4/a/./b','unknown/a'):
            with self.assertRaises(ValueError):b.path_ok(s)
    def test_unsafe_tar(self):
        for name,kind in [('profiles-v4/demo/link',tarfile.SYMTYPE),('../outside',tarfile.REGTYPE),('profiles-v4/demo/hard',tarfile.LNKTYPE)]:
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w') as t:
                x=tarfile.TarInfo(name);x.type=kind;x.linkname='/etc/passwd';t.addfile(x)
            with self.assertRaises(ValueError):b.scan_tar(io.BytesIO(data.getvalue()),self.root)
    def test_manifest_mismatch(self):
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w') as t:
            for name,raw in [('profiles-v4/demo/file',b'abc'),('manifest.json',b'{"format":"castom-firefox-backup-1","entries":{}}')]:
                x=tarfile.TarInfo(name);x.size=len(raw);t.addfile(x,io.BytesIO(raw))
        with self.assertRaises(ValueError):b.scan_tar(io.BytesIO(data.getvalue()))
    def test_restore_keeps_previous(self):
        self.make();(self.data/'home/firefox/places.sqlite').write_text('current');
        with patch.object(b.m,'ROOT',self.project/'profiles-v4'),patch.object(b.m,'verified_files',return_value={'proxy_id':'a'*32}),patch.object(b.m,'validate_target'):
            result=b.restore_profile(self.archive,PW,'demo','demo')
        self.assertEqual((self.data/'home/firefox/places.sqlite').read_bytes(),b'data\x00'*1000)
        prev=Path(result.split('PREVIOUS PROFILE: ')[1]);self.assertEqual((prev/'home/firefox/places.sqlite').read_text(),'current')
        with patch.object(b.m,'ROOT',self.project/'profiles-v4'),patch.object(b.m,'verified_files',return_value={'proxy_id':'a'*32}),patch.object(b.m,'validate_target'):
            b.rollback_profile(prev.parent.parent.name,'demo','demo')
        self.assertEqual((self.data/'home/firefox/places.sqlite').read_text(),'current')
    def test_restore_confirm(self):
        self.make()
        with self.assertRaises(ValueError):b.restore_profile(self.archive,PW,'demo','other')
    def test_failed_backup_blocks_update(self):
        with patch.object(b.updates,'operation',return_value=contextlib.nullcontext()),patch.object(b,'guard',return_value=contextlib.nullcontext()),patch.object(b.updates,'all_idle'),patch.object(b.updates,'info',return_value={'commit':'a'*64}),patch.object(b,'create',side_effect=ValueError('bad backup')),patch.object(b.updates,'flatpak_update') as u:
            with self.assertRaises(ValueError):b.backup_then_update(self.archive,PW)
            u.assert_not_called()
    def test_successful_backup_before_update(self):
        events=[]
        with patch.object(b.updates,'operation',return_value=contextlib.nullcontext()),patch.object(b,'guard',return_value=contextlib.nullcontext()),patch.object(b.updates,'all_idle'),patch.object(b.updates,'info',return_value={'commit':'a'*64}),patch.object(b,'create',side_effect=lambda *a,**k:events.append('backup')),patch.object(b.updates,'flatpak_update',side_effect=lambda *a:events.append('update')):
            b.backup_then_update(self.archive,PW)
        self.assertEqual(events,['backup','update'])
    def test_catalogue_merge_and_conflict(self):
        from proxies import Catalogue as PC
        from dns_catalog import Catalogue as DC
        root=self.project
        class Proxy(PC):
            def __init__(self,path=root/'proxy-catalog'):super().__init__(path)
        class DNS(DC):
            def __init__(self,path=root/'dns-catalog'):super().__init__(path)
        def item(name):return dict(name=name,kind='SOCKS5',host='127.0.0.1',port=1096,auth=False,secret_id=None)
        p=Proxy();p.root.mkdir(mode=0o700);p.write({'a'*32:item('original')})
        with patch.object(b,'sources',return_value=[(p.root/'catalog.json','proxy-catalog/catalog.json')]):self.make()
        p.write({'b'*32:item('other')})
        with patch.object(b,'Catalogue',Proxy),patch.object(b,'DNSCatalogue',DNS):
            b.restore_catalogues(self.archive,PW,'MERGE');self.assertEqual(set(p.read()),{'a'*32,'b'*32})
            before=p.read();b.restore_catalogues(self.archive,PW,'MERGE');self.assertEqual(p.read(),before)
            p.write({'a'*32:item('changed')});before=p.read()
            with self.assertRaisesRegex(ValueError,'conflict'):b.restore_catalogues(self.archive,PW,'MERGE')
            self.assertEqual(p.read(),before)
    def test_catalogue_name_conflict_leaves_both_catalogues_unchanged(self):
        from proxies import Catalogue as PC
        from dns_catalog import Catalogue as DC, PRESETS
        root=self.project
        class Proxy(PC):
            def __init__(self,path=root/'proxy-catalog'):super().__init__(path)
        class DNS(DC):
            def __init__(self,path=root/'dns-catalog'):super().__init__(path)
        def item(name,port):return dict(name=name,kind='SOCKS5',host='127.0.0.1',port=port,auth=False,secret_id=None)
        proxy=Proxy();dns=DNS()
        for catalogue in (proxy,dns):catalogue.root.mkdir(mode=0o700)
        proxy.write({'a'*32:item(' office ',1080)})
        dns.write({'Archived DNS':dict(PRESETS['Cloudflare'])})
        sources=[(proxy.root/'catalog.json','proxy-catalog/catalog.json'),
                 (dns.root/'catalog.json','dns-catalog/catalog.json')]
        with patch.object(b,'sources',return_value=sources):self.make()
        proxy.write({'b'*32:item('Office',1081)})
        dns.write({'Current DNS':dict(PRESETS['Cloudflare'])})
        before={p:p.read_bytes() for p,_ in sources}
        with patch.object(b,'Catalogue',Proxy),patch.object(b,'DNSCatalogue',DNS):
            with self.assertRaisesRegex(ValueError,'Proxy name conflict: office'):
                b.restore_catalogues(self.archive,PW,'MERGE')
        self.assertEqual({p:p.read_bytes() for p in before},before)
    def test_archive_restore_and_collision(self):
        token='demo--20261210T123456--'+'a'*12
        with patch.object(b,'sources',return_value=[(self.data,'archives-v4/'+token)]):self.make()
        dest=self.project/'archives-v4'
        with patch.object(b.m,'ARCHIVE',dest):
            b.restore_archive(self.archive,PW,token,token)
            self.assertTrue((dest/token/'home/firefox/places.sqlite').is_file())
            with self.assertRaises(OSError):b.restore_archive(self.archive,PW,token,token)
    def test_install_patch_and_idempotence(self):
        target=self.root/'install';target.mkdir()
        for rel,*_ in installer.FILES:
            f=target/rel;f.parent.mkdir(exist_ok=True);shutil.copy2(installer.PROJECT/rel,f)
        installer.patch(target);data=[(target/r).read_bytes() for r,*_ in installer.FILES];installer.patch(target)
        self.assertEqual(data,[(target/r).read_bytes() for r,*_ in installer.FILES]);self.assertIn(b'v5.8/backup_window.py',data[0]);self.assertIn(b'backup-update',data[1])
    def test_install_unknown_aborts_before_change(self):
        target=self.root/'install';target.mkdir()
        for rel,*_ in installer.FILES:
            f=target/rel;f.parent.mkdir(exist_ok=True);shutil.copy2(installer.PROJECT/rel,f)
        p=target/installer.FILES[-1][0];p.write_bytes(p.read_bytes()+b'# local edit\n');before=[(target/r).read_bytes() for r,*_ in installer.FILES]
        with self.assertRaises(ValueError):installer.patch(target)
        self.assertEqual(before,[(target/r).read_bytes() for r,*_ in installer.FILES])
    def test_absent_optional_dns_and_real_sources(self):
        from proxies import Catalogue as PC
        class Proxy(PC):
            def __init__(self,path=self.project/'proxy-catalog'):super().__init__(path)
        with patch.object(b,'sources',side_effect=REAL_SOURCES),patch.object(b,'Catalogue',Proxy):
            r=self.make(settings=False,code=False)
        self.assertFalse((self.project/'dns-catalog').exists())
        self.assertIn('profiles-v4/demo/home/firefox/places.sqlite',r['entries'])
    def test_alias_parent(self):
        alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
        self.assertEqual(b.safe_destination(alias/'new.cfbackup'),self.root/'new.cfbackup')
    def test_metadata(self):
        r=self.make(components={'firefox':{'commit':'a'*64}});self.assertEqual(b.read_snapshot(self.archive,PW)['components'],r['components'])
    def test_rename_noreplace(self):
        a=self.root/'a';z=self.root/'z';a.mkdir();z.mkdir()
        with self.assertRaises(OSError):b.rename2(a,z,1)
        self.assertTrue(a.exists() and z.exists())

if __name__=='__main__':unittest.main()
