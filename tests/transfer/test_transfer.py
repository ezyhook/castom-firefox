import contextlib,json,os,shutil,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import transfer as t
import install as installer
from dns_settings import PRESETS
from proxies import Catalogue as PC

b=t.b
PW='transfer-test-only-long-password'
A='a'*32; B='b'*32

class TransferTests(unittest.TestCase):
    def setUp(self):
        self.old_umask=os.umask(0o077);self.addCleanup(os.umask,self.old_umask)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
        self.src=self.root/'old-user-project';self.dst=self.root/'new-user-project';self.arc=self.root/'test.cfbackup';self.model=b.m.model()
        for p in (self.src,self.dst):
            p.mkdir();(p/'profiles-v4').mkdir();(p/'backups').mkdir();(p/'proxy-catalog').mkdir()
        self.source=self.make_profile(self.src,'demo',1102,A)
        self.cat=PC(self.dst/'proxy-catalog');self.cat.write({B:dict(name='new proxy',kind='SOCKS5',host='127.0.0.1',port=1099,auth=False,secret_id=None)})
        PC(self.src/'proxy-catalog').write({A:dict(name='old proxy',kind='SOCKS5',host='127.0.0.1',port=1096,auth=False,secret_id=None)})
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(b.m,'model',return_value=self.model))
        self.stack.enter_context(patch.object(b.updates,'info',return_value={'commit':'c'*64}))
        self.stack.enter_context(patch.object(b.m,'call',return_value={'version':'5.5'}))
        self.stack.enter_context(patch.object(b.m,'command',side_effect=lambda args:'en_US.utf8\n' if args[0]=='locale' else ('listener' if ':1101' in args[-1] else '')))
        self.stack.enter_context(patch.object(b,'offline',side_effect=lambda **kw:contextlib.nullcontext(b.names(b.PROJECT))))
    def make_profile(self,project,name,port,proxy):
        p=project/'profiles-v4'/name;p.mkdir();home=p/'home';(home/'firefox').mkdir(parents=True);(home/'Downloads').mkdir();(home/'Downloads'/'example.txt').write_text('download');(home/'firefox'/'places.sqlite').write_bytes(b'fake sqlite fixture');(home/'firefox'/'cache2').mkdir();(home/'firefox'/'cache2'/'cache').write_text('cache')
        c=dict(name=name,timezone='America/New_York',locale='en_US.UTF-8',browser_language='en-US',gateway_port=port,proxy_id=proxy,dns=PRESETS['Quad9'],ip_mode='ipv4')
        self.model.write_json(p/'config.json',c);self.model.write_json(p/'sing-box-dns.json',self.model.gateway(c));(home/'firefox'/'user.js').write_text(self.model.preferences(c,home));return p
    @contextlib.contextmanager
    def project(self,p):
        with contextlib.ExitStack() as s:
            for mod,field,value in ((t,'PROJECT',p),(b,'PROJECT',p),(b.m,'ROOT',p/'profiles-v4'),(self.model,'ROOT',p/'profiles-v4'),(self.model,'LEGACY',p/'profiles')):s.enter_context(patch.object(mod,field,value))
            for mod in (t,b,b.m):s.enter_context(patch.object(mod,'Catalogue',side_effect=lambda:PC(p/'proxy-catalog')))
            yield
    def export(self,**kw):
        with self.project(self.src):return t.export_profile(self.arc,PW,'demo',**kw)
    def migrate(self,**kw):
        args=dict(original='demo',name='demo-copy',proxy=B);args.update(kw)
        with self.project(self.dst):return t.import_profile(self.arc,PW,**args)
    def test_export_is_profile_only(self):
        r=self.export();self.assertEqual(t.profiles(r),['demo']);self.assertEqual({k.split('/')[0] for k in r['entries']},{'profiles-v4'});self.assertEqual(r['components']['firefox']['commit'],'c'*64);self.assertFalse(any('cache2' in k for k in r['entries']));self.assertEqual(self.arc.stat().st_mode&0o777,0o600)
    def test_real_cross_path_roundtrip(self):
        self.export();self.make_profile(self.dst,'neighbor',1102,B);r=self.migrate();p=Path(r['path']);c=json.loads((p/'config.json').read_text());self.assertEqual(r['port'],1103);self.assertEqual(c['proxy_id'],B);self.assertEqual(c['dns'],PRESETS['Quad9']);self.assertEqual(c['ip_mode'],'ipv4');self.assertEqual(c['timezone'],'America/New_York');self.assertEqual((p/'home/firefox/places.sqlite').read_bytes(),b'fake sqlite fixture');self.assertEqual((p/'home/Downloads/example.txt').read_text(),'download');self.assertEqual((p/'home/firefox/user.js').read_text(),self.model.preferences(c,p/'home'));self.assertNotIn(str(self.src),(p/'home/firefox/user.js').read_text());self.assertTrue((self.src/'profiles-v4/demo/config.json').exists());self.assertEqual(set(self.cat.read()),{B});self.assertFalse(list((self.dst/'backups').glob('.cf59-import-*')))
    def test_no_downloads(self):
        self.export(downloads=False);r=self.migrate();self.assertEqual(list((Path(r['path'])/'home/Downloads').iterdir()),[])
    def test_existing_name_no_overwrite(self):
        self.export();p=self.make_profile(self.dst,'demo-copy',1104,B);before=(p/'config.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'already exists'):self.migrate()
        self.assertEqual((p/'config.json').read_bytes(),before)
    def test_unknown_proxy(self):
        self.export()
        with self.assertRaisesRegex(ValueError,'existing local proxy'):self.migrate(proxy=A)
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def test_port_collision(self):
        self.export();self.make_profile(self.dst,'neighbor',1105,B)
        for port in (1101,1105,1100):
            with self.assertRaises(ValueError):self.migrate(port=port)
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def test_wrong_password(self):
        self.export()
        with self.project(self.dst),self.assertRaises(Exception):t.import_profile(self.arc,'wrong-password-123','demo','demo-copy',B)
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists());self.assertFalse(list((self.dst/'backups').glob('.cf59-import-*')))
    def test_modified_archive(self):
        self.export();fp=t.ui.fingerprint(self.arc);self.arc.write_bytes(self.arc.read_bytes()+b'x')
        with self.assertRaisesRegex(ValueError,'Archive changed'):self.migrate(expected=fp)
    def test_tamper_no_publication(self):
        self.export();raw=bytearray(self.arc.read_bytes());raw[len(raw)//2]^=1;self.arc.write_bytes(raw)
        with self.assertRaises(Exception):self.migrate()
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def test_missing_secret(self):
        self.export();entry=self.cat.read()[B];entry.update(auth=True,secret_id='d'*32);self.cat.write({B:entry})
        with patch.object(PC,'keys',return_value=type('Keys',(),{'get':lambda *_: (_ for _ in ()).throw(ValueError('Missing Keyring secret'))})()):
            with self.assertRaisesRegex(ValueError,'Missing Keyring'):self.migrate()
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def test_legacy_full_backup_import(self):
        with self.project(self.src):b.create(self.arc,PW,selected=['demo'],archives=False,catalogues=True,settings=False,code=False,components=None)
        self.assertEqual(t.profiles(t.inspect(self.arc,PW)),['demo']);r=self.migrate();self.assertIsNone(r['source_commit']);self.assertEqual(set(self.cat.read()),{B})
    def test_invalid_names(self):
        self.export()
        for name in ('../bad','test','a'*21):
            with self.assertRaises(ValueError):self.migrate(name=name)
    def test_no_active_profiles(self):
        with self.project(self.src):b.create(self.arc,PW,selected=[],archives=False,catalogues=True,settings=False,code=False)
        with self.assertRaisesRegex(ValueError,'No transferable'):t.inspect(self.arc,PW)
    def test_managed_source_mismatch(self):
        self.export()
        with self.project(self.dst),patch.object(t,'source_config',side_effect=ValueError('bad source')):
            with self.assertRaisesRegex(ValueError,'bad source'):self.migrate()
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def test_active_session_refusal(self):
        self.export()
        with patch.object(b,'offline',side_effect=ValueError('Active session')):
            with self.assertRaisesRegex(ValueError,'Active session'):self.migrate()
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def test_symlink_destination_refusal(self):
        self.export();p=self.dst/'profiles-v4/demo-copy';p.symlink_to(self.source)
        with self.assertRaisesRegex(ValueError,'already exists|Unsafe file or directory'):self.migrate()
        self.assertTrue(p.is_symlink());self.assertTrue(self.source.is_dir())
    def test_actual_managed_source_mismatch(self):
        (self.source/'home/firefox/user.js').write_text('unexpected preferences')
        with self.project(self.src),patch.object(b,'sources',return_value=[(self.source,'profiles-v4/demo')]):b.create(self.arc,PW)
        with self.assertRaisesRegex(ValueError,'user.js differs'):self.migrate()
        self.assertFalse((self.dst/'profiles-v4/demo-copy').exists())
    def installer_fixture(self):
        for rel,*_ in installer.FILES:
            p=self.dst/rel;p.parent.mkdir(exist_ok=True);data=(installer.PROJECT/rel).read_bytes()
            if rel.endswith('manager.py') and installer.sha(data)==installer.NEW:
                data=data.replace(installer.INSERT,b'').replace(b'Castom Firefox Manager v5.9',b'Castom Firefox Manager v5.8').replace('Профили Firefox · v5.9'.encode(),'Профили Firefox · v5.8'.encode())
            if rel.endswith('backup.py'):data=data.replace(installer.NEW_SOURCE,installer.OLD_SOURCE)
            p.write_bytes(data)
    def test_installer(self):
        self.installer_fixture();target=self.dst/'v5.6/manager.py';old=target.read_bytes();installer.install(self.dst);new=target.read_bytes();self.assertIn(b'v5.9/transfer_window.py',new);self.assertIn(b'v5.8/backup_window.py',new);self.assertIn(installer.NEW_SOURCE,(self.dst/'v5.8/backup.py').read_bytes());installer.install(self.dst);self.assertEqual(new,target.read_bytes());self.assertEqual(old,next((self.dst/'backups').glob('v59-ui-*/manager.py')).read_bytes())
    def test_installer_refuses_local_edit(self):
        self.installer_fixture();target=self.dst/'v5.8/backup.py';target.write_text('local edit');old=(self.dst/'v5.6/manager.py').read_bytes()
        with self.assertRaises(ValueError):installer.install(self.dst)
        self.assertEqual(old,(self.dst/'v5.6/manager.py').read_bytes())

if __name__=='__main__':unittest.main()
