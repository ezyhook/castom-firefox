import hashlib,importlib.util,io,json,os,subprocess,tarfile,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
import updates as u
import admin as a
import install_user as installer


def legacy_model():
    """Historical controller fixture; never shipped as application code."""
    path=Path(__file__).parent/'fixtures/system/daemon.py'
    spec=importlib.util.spec_from_file_location('cf_gateway_config',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def elf():
    x=bytearray(128);x[:6]=b'\x7fELF\x02\x01';x[18:20]=b'\x3e\x00';return bytes(x)

def archive(name, content=None, link=False):
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode='w:gz') as t:
        m=tarfile.TarInfo(name)
        if link: m.type=tarfile.SYMTYPE;m.linkname='/etc/shadow';t.addfile(m)
        else: m.size=len(content);t.addfile(m,io.BytesIO(content))
    return b.getvalue()

def release(data):
    n='sing-box-1.14.8-linux-amd64.tar.gz'
    return {'tag_name':'v1.14.8','draft':False,'prerelease':False,'assets':[{'name':n,'digest':'sha256:'+hashlib.sha256(data).hexdigest(),'size':len(data),'browser_download_url':'https://github.com/SagerNet/sing-box/releases/download/v1.14.8/'+n}]}

class UpdatesTests(unittest.TestCase):
    def test_release(self):
        x=release(b'abc'); self.assertEqual(u.release_asset(x)['version'],'1.14.8')
        for key,value in [('prerelease',True),('draft',True),('tag_name','v1.15.0-alpha.1')]:
            with self.assertRaises(ValueError): u.release_asset({**x,key:value})
    def test_release_digest_and_url(self):
        for field,value in [('digest',None),('digest','sha256:abc'),('browser_download_url','https://evil.example/x'),('size',u.MAX+1)]:
            x=release(b'abc');x['assets'][0][field]=value
            with self.assertRaises(ValueError):u.release_asset(x)
    def test_extract(self):
        data=archive('sing-box-1.14.8-linux-amd64/sing-box',elf()); asset=u.release_asset(release(data))
        self.assertEqual(u.extract_binary(data,asset),elf())
        with self.assertRaises(ValueError):u.extract_binary(data+b'0',asset)
    def test_extract_unsafe(self):
        for data in (archive('../../sing-box',elf()),archive('sing-box-1.14.8-linux-amd64/sing-box',link=True),archive('sing-box-1.14.8-linux-amd64/sing-box',b'invalid'*20)):
            with self.assertRaises(ValueError):u.extract_binary(data,u.release_asset(release(data)))
    def test_read_binary(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'binary';p.write_bytes(elf())
            self.assertEqual(a.read_binary(p,os.getuid()),elf())
            with self.assertRaises(ValueError):a.read_binary(p,os.getuid()+1)
            q=p.with_name('symlink');q.symlink_to(p)
            with self.assertRaises(OSError):a.read_binary(q,os.getuid())
    def test_flatpak_no_update_preserves_record(self):
        with tempfile.TemporaryDirectory() as td,patch.object(u,'all_idle'),patch.object(u,'info',return_value={'ref':'app/org.mozilla.firefox/x86_64/stable','commit':'a'*64,'origin':'flathub'}),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'command',return_value='a'*64) as c:
            p=Path(td)/u.ROLLBACK_RECORD;p.write_text('old')
            self.assertIn('up to date',u.flatpak_update('firefox'));self.assertEqual(p.read_text(),'old'); self.assertEqual(c.call_count,1)
    def test_flatpak_update_target(self):
        f={'ref':u.APP_REF,'commit':'a'*64,'origin':'flathub','runtime':'org.freedesktop.Platform/x86_64/25.08','installation':'castom-firefox-private'}
        with tempfile.TemporaryDirectory() as td,patch.object(u,'all_idle'),patch.object(u,'info',side_effect=[f,{**f,'commit':'b'*64}]),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'command',side_effect=['b'*64,'done']) as c:
            self.assertEqual(u.flatpak_update('firefox'),'done')
            self.assertEqual(c.call_args.args[-1],u.APP_REF)
            self.assertEqual(json.loads((Path(td)/u.ROLLBACK_RECORD).read_text())['commit'],'a'*64)

    def test_failed_firefox_update_keeps_prior_rollback_when_unchanged(self):
        f={'ref':u.APP_REF,'commit':'a'*64,'origin':'flathub','installation':'castom-firefox-private'}
        old=json.dumps({**f,'commit':'c'*64}).encode()
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/u.ROLLBACK_RECORD;p.write_bytes(old);p.chmod(0o600)
            with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'info',side_effect=[f,f]),patch.object(u,'command',side_effect=['b'*64,ValueError('injected Flatpak failure')]):
                with self.assertRaisesRegex(ValueError,'injected Flatpak failure'):
                    u.flatpak_update('firefox')
            self.assertEqual(p.read_bytes(),old)

    def test_failed_firefox_update_drops_new_record_when_unchanged_and_no_prior(self):
        f={'ref':u.APP_REF,'commit':'a'*64,'origin':'flathub','installation':'castom-firefox-private'}
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/u.ROLLBACK_RECORD
            with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'info',side_effect=[f,f]),patch.object(u,'command',side_effect=['b'*64,ValueError('injected Flatpak failure')]):
                with self.assertRaisesRegex(ValueError,'injected Flatpak failure'):
                    u.flatpak_update('firefox')
            self.assertFalse(p.exists())

    def test_failed_firefox_update_preserves_pretransaction_commit_if_changed(self):
        f={'ref':u.APP_REF,'commit':'a'*64,'origin':'flathub','installation':'castom-firefox-private'}
        old=json.dumps({**f,'commit':'c'*64}).encode()
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/u.ROLLBACK_RECORD;p.write_bytes(old);p.chmod(0o600)
            with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'info',side_effect=[f,{**f,'commit':'b'*64}]),patch.object(u,'command',side_effect=['b'*64,ValueError('exit failed after deployment')]):
                with self.assertRaisesRegex(ValueError,'exit failed after deployment'):
                    u.flatpak_update('firefox')
            self.assertEqual(json.loads(p.read_bytes())['commit'],'a'*64)

    def test_false_successful_firefox_update_restores_prior_record(self):
        f={'ref':u.APP_REF,'commit':'a'*64,'origin':'flathub','installation':'castom-firefox-private'}
        old=json.dumps({**f,'commit':'c'*64}).encode()
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/u.ROLLBACK_RECORD;p.write_bytes(old);p.chmod(0o600)
            with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'info',side_effect=[f,f]),patch.object(u,'command',side_effect=['b'*64,'done']):
                with self.assertRaisesRegex(ValueError,'differs from expected remote'):
                    u.flatpak_update('firefox')
            self.assertEqual(p.read_bytes(),old)

    def test_firefox_update_refuses_symlink_rollback_record(self):
        f={'ref':u.APP_REF,'commit':'a'*64,'origin':'flathub','installation':'castom-firefox-private'}
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)/'target';target.write_text('do not touch')
            (Path(td)/u.ROLLBACK_RECORD).symlink_to(target)
            with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=Path(td)),patch.object(u,'info',return_value=f),patch.object(u,'command',return_value='b'*64) as c:
                with self.assertRaises(OSError):
                    u.flatpak_update('firefox')
                self.assertEqual(c.call_count,1)
            self.assertEqual(target.read_text(),'do not touch')
    def test_root_check_idle(self):
        with patch.object(a,'run',return_value='castom-firefox4-browser-us.service'):
            with self.assertRaisesRegex(ValueError,'Close all'):a.check_idle()
        with patch.object(a,'run',side_effect=['','castom-firefox4-us','123']):
            with self.assertRaisesRegex(ValueError,'Namespace'):a.check_idle()
    def test_root_api_code(self):
        with patch.object(a.pwd,'getpwuid',return_value=MagicMock(pw_gid=1000)),patch.object(a,'run') as r:
            a.api(1000,True); compile(r.call_args.args[-2],'<api>','exec')
    def test_request_validation_and_protocols(self):
        d=legacy_model(); req=dict(op='probe-update',name='us',endpoint=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1096,credentials=None),gateway=1102,wayland='wayland-0',dns=d._dns.PRESETS['Quad9'],ip_mode='ipv4')
        self.assertEqual(d.validate(req),('probe-update','us'))
        for key,value in [('op','exec'),('name','../etc'),('gateway',1096),('ip_mode','bad')]:
            with self.assertRaises(ValueError):d.validate({**req,key:value})
        with self.assertRaises(ValueError):d.validate({**req,'binary':'/tmp/evil'})
        cfg=d.gateway_config(req['endpoint'],1102,req['dns'],'ipv4'); self.assertEqual(cfg['dns']['strategy'],'ipv4_only'); self.assertEqual(cfg['outbounds'][0]['server_port'],1096)
    def test_probe_dispatch_locked(self):
        d=legacy_model(); b=object.__new__(d.Broker)
        with patch.object(d,'validate',return_value=('probe-update','us')),patch.object(d,'update_lock') as lock,patch.object(b,'start',return_value='ok') as start:
            self.assertEqual(b.dispatch({}),'ok');lock.assert_called_once();start.assert_called_once_with('us',{},trial=True)
    def test_trial_requires_candidate(self):
        d=legacy_model(); b=object.__new__(d.Broker)
        with tempfile.TemporaryDirectory() as td,patch.object(d,'CANDIDATE',Path(td)/'missing'),patch.object(d,'PROOF',Path(td)/'proof'),patch.object(b,'reap'),patch.object(d,'idle'),patch.object(d,'all_idle'):
            with self.assertRaisesRegex(ValueError,'No staged'):b.start('us',{},trial=True)

    def test_trial_no_browser_and_proof(self):
        d=legacy_model(); broker=object.__new__(d.Broker); broker.uid=1000;broker.gid=1000;broker.home='/home/test';broker.user='test';broker.project=Path('/tmp/project')
        req=dict(op='probe-update',name='us',endpoint=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1096,credentials=None),gateway=1102,wayland='wayland-0',dns=d._dns.PRESETS['Quad9'],ip_mode='ipv4')
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); runs=root/'runs';runs.mkdir(); candidate=root/'candidate';candidate.write_bytes(elf()); proof=root/'proof'; events=[]
            def cmd(tool,*args,**kwargs):
                out=''
                if tool=='ip' and '-j' in args:out='[{"ifname":"lo"}]'
                elif '/usr/bin/readlink' in args:out='net:[12345]\n'
                elif '/usr/bin/curl' in args:events.append('proxy-test');out='192.0.2.42\n'
                return subprocess.CompletedProcess([],0,out,'')
            def unit(name,part,props,args,**kw):
                events.append(part)
                if part=='dns': self.assertIn(candidate,args)
            with patch.object(d,'RUNS',runs),patch.object(d,'PINROOT',root/'pins'),patch.object(d,'CANDIDATE',candidate),patch.object(d,'PROOF',proof),patch.object(broker,'reap'),patch.object(d,'idle'),patch.object(d,'all_idle'),patch.object(d,'listener',side_effect=[True,False]),patch.object(d,'ns_exists',return_value=True),patch.object(d,'cmd',side_effect=cmd),patch.object(d,'pin_programs',return_value=(root/'pin',{})),patch.object(d,'verify',return_value='six'),patch.object(d.os,'chown'),patch.object(broker,'run_unit',side_effect=unit),patch.object(broker,'wait'),patch.object(d,'state',return_value={'ActiveState':'active'}),patch.object(broker,'stop_network',side_effect=lambda n:events.append('stop')),patch.object(d,'pids',return_value=[]),patch.object(broker,'remove_run',side_effect=lambda n:events.append('remove')):
                self.assertIn('EXTERNAL_IP=192.0.2.42',broker.start('us',req,trial=True))
            self.assertEqual(events,['dns','relay-host','relay-netns','proxy-test','stop','remove']); self.assertEqual(json.loads(proof.read_text())['sha256'],hashlib.sha256(elf()).hexdigest())
    def test_no_proof_on_failed_trial(self):
        d=legacy_model(); broker=object.__new__(d.Broker)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); candidate=root/'candidate';candidate.write_bytes(elf());proof=root/'proof';proof.write_text('stale')
            with patch.object(d,'CANDIDATE',candidate),patch.object(d,'PROOF',proof),patch.object(d,'RUNS',root),patch.object(d,'PINROOT',root/'pins'),patch.object(broker,'reap'),patch.object(d,'idle'),patch.object(d,'all_idle'),patch.object(d,'endpoint',side_effect=ValueError('bad endpoint')):
                with self.assertRaises(ValueError):broker.start('us',{'endpoint':{}},trial=True)
            self.assertFalse(proof.exists())
    def test_install_user_idempotent(self):
        project=u.PROJECT
        if not (project/'v5.6/manager.py').is_file() or not (project/'v5.5/client.py').is_file(): self.skipTest('installed v5.6/v5.5 fixtures unavailable')
        import shutil
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for rel in ('v5.6/manager.py','v5.5/client.py'):
                p=root/rel;p.parent.mkdir(exist_ok=True);shutil.copyfile(project/rel,p)
            installer.patch(root);first=(root/'v5.6/manager.py').read_bytes();installer.patch(root)
            self.assertEqual(first,(root/'v5.6/manager.py').read_bytes());self.assertIn(b'v5.7/update_window.py',first);self.assertTrue((root/'v5.5/update_guard.py').is_file())

    def test_auto_preferences(self):
        with tempfile.TemporaryDirectory() as td,patch.object(u,'preferences_path',return_value=Path(td)/'update.json'):
            self.assertTrue(u.auto_enabled());u.set_auto(False);self.assertFalse(u.auto_enabled());u.set_auto(True);self.assertTrue(u.auto_enabled());(Path(td)/'update.json').write_text('bad');self.assertFalse(u.auto_enabled())
    def test_activate_refuses_missing_or_wrong_proof(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); candidate=root/'candidate';candidate.write_bytes(elf());proof=root/'proof';proof.write_text(json.dumps({'sha256':'0'*64,'time':0}))
            with patch.object(a,'HERE',a.NEW),patch.object(a,'protected',side_effect=lambda p,*args:p),patch.object(a,'run',side_effect=[str(a.NEW/'daemon.py'),'active']),patch.object(a,'lock'),patch.object(a,'check_idle'),patch.object(a,'CAND',candidate),patch.object(a,'PROOF',proof),patch.object(a,'read_binary',return_value=elf()),patch.object(a,'atomic') as write:
                with self.assertRaisesRegex(ValueError,'not passed'):a.change({},1000,'activate',[])
                write.assert_not_called()
    def test_activate_correct_proof(self):
        import time
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); candidate=root/'candidate';candidate.write_bytes(elf());proof=root/'proof';proof.write_text(json.dumps({'sha256':a.sha(elf()),'time':time.time()}))
            with patch.object(a,'HERE',a.NEW),patch.object(a,'protected',side_effect=lambda p,*args:p),patch.object(a,'run',side_effect=[str(a.NEW/'daemon.py'),'active']),patch.object(a,'lock'),patch.object(a,'check_idle'),patch.object(a,'CAND',candidate),patch.object(a,'PROOF',proof),patch.object(a,'read_binary',side_effect=[elf(),b'old']),patch.object(a,'atomic') as write:
                a.change({},1000,'activate',[])
                self.assertEqual(write.call_args_list[0].args,(a.PREV,b'old',0o755));self.assertEqual(write.call_args_list[1].args,(a.BIN,elf(),0o755));self.assertFalse(proof.exists());self.assertFalse(candidate.exists())

if __name__=='__main__':unittest.main()
