"""Pinned sing-box update transactions. No real service or network is changed."""
import base64
import contextlib
import importlib.util
import json
import os
import pwd
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import trusted_runtime as runtime
import runtime_stage

HERE=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cf_update_admin',HERE/'runtime-controller/admin.py')
admin=importlib.util.module_from_spec(spec);spec.loader.exec_module(admin)


def elf(value):
    raw=bytearray(100);raw[:6]=b'\x7fELF\x02\x01';raw[18:20]=b'\x3e\x00';raw[-1]=value
    return bytes(raw)


class RuntimeUpdate(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='cf-update-');self.addCleanup(temp.cleanup)
        self.root=Path(temp.name);self.project=self.root/'chosen-project';self.project.mkdir(mode=0o700)
        self.data=self.project/'data';self.data.mkdir(mode=0o700)
        self.uid=os.getuid() or pwd.getpwnam('nobody').pw_uid
        self.old=elf(1);self.new=elf(2);self.a=runtime.sha(self.old);self.b=runtime.sha(self.new)
        self.code=Path(runtime.__file__).read_bytes()
        for folder in ('system','system/controller','config','bin'):(self.data/folder).mkdir(mode=0o700)
        pins={}
        for name in runtime.SOURCE_FILES:
            data=runtime_stage.source(name).read_bytes();pins[name]=runtime.sha(data)
            self.write('system/controller/'+name,data)
        self.write('bin/'+self.a,self.old);self.write('bin/'+self.b,self.new)
        self.write('config/controller.json',runtime.config_bytes(self.project,self.uid))
        if os.getuid()==0:
            for path in (self.project,*self.project.rglob('*')):os.chown(path,self.uid,-1)
        self.record=runtime.build_record(self.project,self.uid,pins,self.a)
        self.unit=admin.unit_for(runtime,self.record,self.code)
        self.proof={'sha256':self.b,'authorization':runtime.sha(runtime.canonical(self.record)),
                    'time':int(time.time()),'network_modes':['socks','tun'],
                    'udp_mode':'off','udp_verified':False}

    def write(self,path,data):
        p=self.data/path;p.write_bytes(data);p.chmod(0o600)
        if os.getuid()==0:os.chown(p,self.uid,-1)
        return p

    def activation(self,proof=None,action='activate'):
        proof=self.proof if proof is None else proof
        with patch.object(admin,'read_root',side_effect=[self.new,json.dumps(proof).encode()]):
            return admin.authorized_change(runtime,self.record,action,self.b)

    def test_uot_activation_needs_matching_proof_and_preserves_rollback(self):
        proof=dict(self.proof,udp_mode='uot-v2',udp_verified=True)
        for bad in (self.proof,dict(proof,udp_verified=1),dict(proof,udp_verified=False),
                    dict(proof,udp_mode='off'),dict(proof,sha256=self.a),
                    dict(proof,authorization='0'*64),dict(proof,time=0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.activation(bad,'activate-uot')
        with self.assertRaises(ValueError):
            self.activation(proof)
        active=self.activation(proof,'activate-uot')
        self.assertEqual(active,dict(self.record,active=self.b,previous=self.a))
        restored=admin.authorized_change(runtime,active,'rollback')
        self.assertEqual(restored,dict(self.record,active=self.a,previous=self.b))

    def test_caller_uid_accepts_pkexec_127_compatibility_environment(self):
        for env in ({'PKEXEC_UID':'1000','SUDO_UID':'1000','SUDO_GID':'1000'},
                    {'PKEXEC_UID':'1000'}, {'SUDO_UID':'1000'}):
            self.assertEqual(admin.caller_uid(env),1000)
        for env in ({}, {'PKEXEC_UID':'0','SUDO_UID':'0'},
                    {'PKEXEC_UID':'1000','SUDO_UID':'1001'},
                    {'PKEXEC_UID':'1000','SUDO_UID':''},
                    {'PKEXEC_UID':'-1'}, {'SUDO_UID':'1000x'},
                    {'PKEXEC_UID':'１０００'}):
            with self.subTest(env=env),self.assertRaises(ValueError):
                admin.caller_uid(env)

    def test_activation_persists_both_exact_hashes_and_swaps_only_binary_pins(self):
        new=self.activation();self.assertEqual(new,dict(self.record,active=self.b,previous=self.a))
        unit=admin.unit_for(runtime,new,self.code)
        encoded=next(x.split(b'=',2)[2] for x in unit.splitlines() if x.startswith(b'Environment=CF_TRUST='))
        self.assertEqual(json.loads(base64.b64decode(encoded)),new)
        self.assertEqual(admin.authorized_change(runtime,new,'rollback'),dict(new,active=self.a,previous=self.b))

    def test_refuse_wrong_trial_authorization_hash_or_expiry(self):
        for bad in ({'network_modes':None},{'network_modes':['socks']},{'network_modes':['tun']},{'sha256':'0'*64},{'authorization':'0'*64},{'time':0},{'time':int(time.time())+60},{'time':'today'}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):self.activation(dict(self.proof,**bad))

    def test_refuse_missing_or_changed_candidate_even_with_valid_proof(self):
        with patch.object(admin,'read_root',side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):admin.authorized_change(runtime,self.record,'activate',self.b)
        self.write('bin/'+self.b,b'tampered')
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):self.activation()

    def test_refuse_rollback_without_authorized_previous_or_missing_blob(self):
        with self.assertRaisesRegex(ValueError,'No authorized'):admin.authorized_change(runtime,self.record,'rollback')
        record=self.activation();(self.data/'bin'/self.a).unlink()
        with self.assertRaises(OSError):admin.authorized_change(runtime,record,'rollback')

    def test_stage_reads_exact_content_and_invalidates_old_proof(self):
        proof=self.root/'proof';proof.write_text('stale')
        with patch.object(admin,'PROOF',proof),patch.object(admin,'replace_root') as replace:
            self.assertEqual(admin.stage(runtime,self.record,self.b),self.b)
            replace.assert_called_once_with(runtime,admin.CAND,self.new,0o755)
        self.assertFalse(proof.exists())
        self.write('bin/'+self.b,self.old)
        with patch.object(admin,'replace_root') as replace,self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            admin.stage(runtime,self.record,self.b)
        replace.assert_not_called()

    def test_stage_rejects_same_hash_and_unpinned_path(self):
        for value in (self.a,'../../binary','0'*63):
            with patch.object(admin,'replace_root') as replace,self.assertRaises(ValueError):admin.stage(runtime,self.record,value)
            replace.assert_not_called()

    def test_stage_refuses_symlink_candidate(self):
        path=self.data/'bin'/self.b;path.unlink();path.symlink_to(self.data/'bin'/self.a)
        with patch.object(admin,'replace_root') as replace,self.assertRaises((OSError,ValueError)):
            admin.stage(runtime,self.record,self.b)
        replace.assert_not_called()

    def simulate(self,fail=False,busy=False):
        new=self.activation();unit=self.root/'unit';unit.write_bytes(self.unit)
        state={'locked':False,'events':[]}
        @contextlib.contextmanager
        def lock(_):
            self.assertFalse(state['locked']);state['locked']=True
            try:yield
            finally:state['locked']=False
        def systemctl(*args):
            state['events'].append(args[0]);self.assertEqual(state['locked'],args[0]!='start')
        def replace(rt,path,data,mode):
            self.assertTrue(state['locked']);path.write_bytes(data)
        def verify(rt,record,code):
            self.assertFalse(state['locked']);self.assertEqual(unit.read_bytes(),admin.unit_for(rt,record,code))
            if fail and record==new:raise ValueError('simulated API failure')
        def idle(_):
            if busy:raise ValueError('active session')
        with patch.multiple(admin,UNIT=unit,PROOF=self.root/'proof',CAND=self.root/'candidate'),patch.object(admin,'selected_unit'),patch.object(admin,'read_root',side_effect=lambda p,*a:p.read_bytes()),patch.object(admin,'replace_root',side_effect=replace),patch.object(admin,'systemctl',side_effect=systemctl),patch.object(admin,'verify_started',side_effect=verify),patch.object(runtime,'runtime_lock',side_effect=lock),patch.object(runtime,'require_idle_publication',side_effect=idle):
            if fail or busy:
                with self.assertRaises(ValueError):admin.switch(runtime,self.record,new,self.code,self.unit)
                self.assertEqual(unit.read_bytes(),self.unit)
            else:
                admin.switch(runtime,self.record,new,self.code,self.unit)
                self.assertEqual(unit.read_bytes(),admin.unit_for(runtime,new,self.code))
        return state['events']

    def test_switch_stops_then_restarts_without_holding_bootstrap_lock(self):
        self.assertEqual(self.simulate(),['stop','daemon-reload','start'])

    def test_failed_api_restores_old_unit_and_restarts_old_service(self):
        self.assertEqual(self.simulate(fail=True),['stop','daemon-reload','start','stop','daemon-reload','start'])

    def test_busy_controller_never_stopped_or_reauthorized(self):
        self.assertEqual(self.simulate(busy=True),[])

    @unittest.skipUnless(os.getuid()==0,'Root-only runtime simulation')
    def test_materialize_new_authorization_and_rebuild_after_reboot(self):
        new=self.activation()
        def compile_fixture(path):
            obj=path/'filter.o';obj.write_bytes(b'fake BPF object, never loaded');obj.chmod(0o644)
        # These directories model the executable cache, not noexec /run.
        with tempfile.TemporaryDirectory(prefix='cf-update-',dir='/var/cache') as temp,tempfile.TemporaryDirectory(prefix='cf-reboot-',dir='/var/cache') as reboot,patch.object(runtime,'compile_bpf',side_effect=compile_fixture):
            run=Path(temp);root=runtime.materialize(self.record,run)
            self.assertEqual((root/'bin/sing-box').read_bytes(),self.old)
            (run/'sing-box.candidate').write_bytes(self.new);(run/'update-probe.json').write_bytes(b'proof')
            runtime.materialize(new,run)
            self.assertFalse((run/'sing-box.candidate').exists());self.assertFalse((run/'update-probe.json').exists())
            for target in (root,runtime.materialize(new,Path(reboot))):
                self.assertEqual((target/'bin/sing-box').read_bytes(),self.new)
                self.assertEqual((target/'bin/sing-box.previous').read_bytes(),self.old)
                self.assertEqual(json.loads((target/'trust.json').read_text()),new)

    @unittest.skipUnless(os.getuid()==0,'Root-only lock simulation')
    def test_administrator_blocks_new_broker_start_without_blocking_bootstrap(self):
        folder=self.root/'controller';folder.mkdir()
        for name in runtime.SOURCE_FILES:(folder/name).write_bytes(runtime_stage.source(name).read_bytes())
        ds=importlib.util.spec_from_file_location('cf_runtime_daemon',folder/'daemon.py')
        daemon=importlib.util.module_from_spec(ds);ds.loader.exec_module(daemon)
        with tempfile.TemporaryDirectory(prefix='cf-update-',dir='/run') as temp:
            root=Path(temp)
            with patch.object(admin,'RUN',root),patch.object(daemon,'RUNTIME',root):
                with admin.administration_lock():
                    with self.assertRaises(BlockingIOError):
                        with daemon.update_lock():pass
                    with runtime.runtime_lock(root):pass
                with daemon.update_lock():pass


    def test_namespace_idle_check_allows_only_empty_managed_namespaces(self):
        def output(args,**kw):
            value=''
            if args[1:]==['netns','list']:value='castom-firefox4-demo (id: 0)\n'
            if args[1:3]==['netns','pids']:value=output.pids
            return subprocess.CompletedProcess(args,0,value,'')
        output.pids=''
        with patch.object(runtime,'RUN',self.root),patch.object(runtime,'PIN',self.root/'pin'),patch.object(runtime,'LEGACY_PIN',self.root/'legacy-pin'),patch.object(runtime.subprocess,'run',side_effect=output):
            runtime.require_idle_publication(self.root)
            output.pids='123\n'
            with self.assertRaisesRegex(ValueError,'still has processes'):runtime.require_idle_publication(self.root)

    def test_restart_verification_checks_project_and_retries_timeout(self):
        new=self.activation()
        timeout=subprocess.TimeoutExpired(['fixture'],5)
        with patch.object(admin,'selected_unit'),patch.object(runtime,'verify_materialized'),patch.object(admin.time,'sleep') as sleep,patch.object(admin.subprocess,'run',side_effect=[timeout,subprocess.CompletedProcess([],0)]) as run:
            admin.verify_started(runtime,new,self.code)
        self.assertEqual(run.call_count,2)
        sleep.assert_called_once_with(.25)
        args=run.call_args.args[0]
        self.assertEqual(args[-4:],[str(self.uid),self.b,json.dumps(self.a),str(self.project)])
        snippet=args[args.index('-c')+1]
        compile(snippet,'<restart-verification>','exec')
        self.assertIn("r['project']==sys.argv[4]",snippet)
        self.assertIn("r['version']=='5.5'",snippet)

    def test_current_rejects_wrong_authorized_uid(self):
        with patch.object(admin,'read_root',return_value=runtime.canonical(self.record)),patch.object(admin,'selected_unit') as unit:
            with self.assertRaisesRegex(ValueError,'Unauthorized'):admin.current(runtime,self.uid+1)
            unit.assert_not_called()

    @unittest.skipUnless(os.getuid()==0,'Root-only protected trial simulation')
    def test_trial_proof_binds_candidate_and_authorization_after_cleanup(self):
        self.run_trial_fixture()

    def test_disposable_uot_trial_proof_and_missing_readiness(self):
        # Only the ownership boundary is simulated here. Keep the root test above.
        original=Path.lstat
        def metadata(path):
            st=original(path)
            if path.name!='sing-box.candidate':return st
            return os.stat_result((*st[:4],0,*st[5:]))
        with patch.object(admin,'protected'),patch.object(Path,'lstat',metadata):
            self.run_trial_fixture(uot=True)

    def run_trial_fixture(self,uot=False):
        folder=self.root/'controller';folder.mkdir()
        for name in runtime.SOURCE_FILES:(folder/name).write_bytes(runtime_stage.source(name).read_bytes())
        ds=importlib.util.spec_from_file_location('cf_runtime_trial_daemon',folder/'daemon.py')
        d=importlib.util.module_from_spec(ds);ds.loader.exec_module(d)
        broker=d.Broker({'uid':self.uid,'project':str(self.project)})
        req=dict(op='probe-update',name='demo',endpoint=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1096,credentials=None),gateway=1102,wayland='wayland-0',dns=d._dns.PRESETS['Quad9'],ip_mode='ipv4')
        with tempfile.TemporaryDirectory(prefix='cf-trial-',dir=self.root if uot else '/run') as temp:
            root=Path(temp);runs=root/'runs';runs.mkdir();trust=root/'trust.json';trust.write_bytes(runtime.canonical(self.record));candidate=root/'sing-box.candidate';proof=root/'proof';events=[]
            with patch.multiple(admin,CAND=candidate,PROOF=proof):admin.stage(runtime,self.record,self.b)
            self.assertEqual(candidate.stat().st_mode&0o777,0o755)
            def cmd(tool,*args,**kwargs):
                out=''
                if tool=='ip' and '-j' in args:out='[{"ifname":"lo"}]'
                elif '/usr/bin/readlink' in args:out='net:[12345]\n'
                elif '/usr/bin/curl' in args:events.append('proxy-test');out='192.0.2.42\n'
                return subprocess.CompletedProcess([],0,out,'')
            def unit(name,part,props,args,**kw):
                events.append(part)
                if part=='dns':
                    self.assertIn(candidate,args)
                    out=json.loads((runs/name/'gateway.json').read_text())['outbounds'][0]
                    self.assertEqual(out.get('udp_over_tcp'),{'enabled':True,'version':2} if uot else None)
                    # Mock the mount baseline captured by the real run_unit.
                    broker.launch_regions[name]=set()
            def tun(name,session,target,binary):
                self.assertEqual(binary,candidate)
                self.assertEqual(session['network_mode'],'tun')
                self.assertEqual(session['external_ip_at_start'],'192.0.2.42')
                self.assertFalse(proof.exists())
                if uot:
                    self.assertEqual(session['udp_mode'],'uot-v2')
                    if ready:session['udp_verified_at_start']=True
                events.append('tun-test')
            def remove(name):
                self.assertFalse(proof.exists());events.append('remove')
                import shutil
                shutil.rmtree(runs/name)
            old_umask=os.umask(0o077)
            try:
                # Enter each patch through ExitStack instead of nesting a
                # with-block for every mock (CPython limits static block depth).
                with contextlib.ExitStack() as stack:
                    for protection in (
                        patch.multiple(d,RUNS=runs,PINROOT=root/'pins',CANDIDATE=candidate,PROOF=proof,TRUST=trust),
                        patch.object(broker,'reap'), patch.object(d,'idle'), patch.object(d,'all_idle'),
                        patch.object(d,'listener',side_effect=lambda port:port==1096),
                        patch.object(d,'ns_exists',return_value=False), patch.object(d,'cmd',side_effect=cmd),
                        patch.object(d,'pin_programs',return_value=(root/'pin',{})), patch.object(d,'verify',return_value='six'),
                        patch.object(d,'verify_process'),patch.object(broker,'run_unit',side_effect=unit),
                        patch.object(broker,'start_tun',side_effect=tun), patch.object(broker,'wait'),
                        patch.object(d,'state',return_value={'ActiveState':'active'}),
                        patch.object(broker,'stop_network',side_effect=lambda n:events.append('stop')),
                        patch.object(d,'pids',return_value=[]),patch.object(broker,'remove_run',side_effect=remove),
                        patch.object(d,'browser_present',return_value=False),
                    ):
                        stack.enter_context(protection)
                    if uot:
                        auto=dict(op='probe-auto',endpoint=req['endpoint'],udp_mode='uot-v2')
                        ready=False
                        proof.write_text('stale')
                        with self.assertRaisesRegex(ValueError,'Missing UDP startup proof'):
                            broker.automatic_probe(auto)
                        self.assertFalse(proof.exists())
                        self.assertFalse(list(runs.iterdir()))
                        self.assertEqual(events[-2:],['stop','remove'])
                        events.clear()
                        ready=True
                        result=broker.automatic_probe(auto)
                        self.assertIn('with UoT v2',result)
                    else:
                        result=broker.start('demo',req,trial=True)
                    self.assertIn('EXTERNAL_IP=192.0.2.42',result)
            finally:os.umask(old_umask)
            self.assertEqual(events,['dns','relay-host','relay-netns','proxy-test','tun-test','stop','remove'])
            self.assertEqual(proof.stat().st_mode&0o777,0o600)
            self.assertEqual(json.loads(proof.read_bytes())['authorization'],runtime.sha(runtime.canonical(self.record)))
            with patch.multiple(admin,CAND=candidate,PROOF=proof):
                action='activate-uot' if uot else 'activate'
                self.assertEqual(admin.authorized_change(runtime,self.record,action,self.b)['active'],self.b)


if __name__=='__main__':unittest.main(verbosity=2)
