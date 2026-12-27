"""Current controller startup outcomes without host services or network traffic."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock,patch

import runtime_stage
import trusted_runtime


class RuntimeStartup(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='cf-startup-')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);controller=self.root/'controller';controller.mkdir()
        for name in trusted_runtime.SOURCE_FILES:shutil.copyfile(runtime_stage.source(name),controller/name)
        spec=importlib.util.spec_from_file_location('cf_startup_controller',controller/'daemon.py')
        self.daemon=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.daemon)

    def test_ip_lookup_is_optional_for_launch_but_required_for_trial(self):
        for failure in (RuntimeError('IP service unavailable'),subprocess.TimeoutExpired('curl',8)):
            with self.subTest(failure=type(failure).__name__),patch.object(self.daemon,'cmd',side_effect=failure) as command:
                self.assertIsNone(self.daemon.external_ip('demo',1000,1000))
                args=command.call_args.args
                self.assertEqual(args[args.index('--connect-timeout')+1],'3')
                self.assertEqual(args[args.index('--max-time')+1],'5')
                with self.assertRaises(type(failure)):
                    self.daemon.external_ip('demo',1000,1000,required=True)
        with patch.object(self.daemon,'cmd',return_value=subprocess.CompletedProcess([],0,'not an IP','')):
            self.assertIsNone(self.daemon.external_ip('demo',1000,1000))
            with self.assertRaises(ValueError):self.daemon.external_ip('demo',1000,1000,required=True)

    def test_readiness_requires_selected_private_flatpak_owner_and_namespace(self):
        d=self.daemon
        project=self.root/'project'
        proc=self.root/'proc';proc.mkdir()
        def create(pid,uid,namespace,browser,*,wrong_exe=False,wrong_app=False):
            folder=proc/str(pid);(folder/'ns').mkdir(parents=True)
            (folder/'root').mkdir()
            (folder/'status').write_text('Uid:\t'+('\t'.join([str(uid)]*4))+'\n')
            title,app,execs=d.browser_type(browser)
            deployed=project/'data/flatpak/app'/app/'x86_64/stable'/('a'*64)/'files'
            exe=deployed/execs[0];exe.parent.mkdir(parents=True,exist_ok=True)
            exe.write_bytes(b'fixture executable')
            if wrong_exe:
                exe=self.root/'wrong'/exe.name;exe.parent.mkdir(exist_ok=True);exe.write_bytes(b'wrong')
            (folder/'exe').symlink_to(exe)
            (folder/'ns/net').symlink_to(namespace)
            (folder/'root/.flatpak-info').write_text('[Application]\nname='+('wrong.app' if wrong_app else app)+'\n[Instance]\napp-path='+str(deployed)+'\n')
        create(11,1001,'net:[55]','librewolf')
        create(12,1000,'net:[66]','librewolf')
        create(13,1000,'net:[55]','firefox')
        create(14,1000,'net:[55]','librewolf',wrong_exe=True)
        create(15,1000,'net:[55]','librewolf',wrong_app=True)
        create(16,1000,'net:[55]','librewolf')
        real_path=Path
        def mapped(value):return proc if value=='/proc' else real_path(value)
        with patch.object(d,'Path',side_effect=mapped),patch.object(d,'pids',return_value=list(range(11,16))):
            self.assertIsNone(d.browser_process('demo',1000,'net:[55]',project,'librewolf'))
            self.assertEqual(d.browser_process('demo',1000,'net:[55]',project,'firefox'),13)
        with patch.object(d,'Path',side_effect=mapped),patch.object(d,'pids',return_value=[16]):
            self.assertEqual(d.browser_process('demo',1000,'net:[55]',project,'librewolf'),16)
            self.assertIsNone(d.browser_process('demo',1000,'net:[55]',project,'firefox'))

    def wait(self, **kw):
        d=self.daemon
        with patch.object(d,'unit_token',return_value='a'*24),patch.object(d,'namespace_identity',return_value='net:[55]'):
            return d.wait_browser('demo',1000,'net:[55]',self.root,'librewolf','a'*24,**kw)

    def test_generation_change_rejects_browser_proof(self):
        with patch.object(self.daemon,'unit_token',return_value='b'*24), \
             patch.object(self.daemon,'browser_process') as process:
            with self.assertRaisesRegex(ValueError,'generation changed'):
                self.daemon.wait_browser('demo',1000,'net:[55]',self.root,'librewolf','a'*24)
            process.assert_not_called()

    def test_browser_early_failure_has_service_exit_details(self):
        with patch.object(self.daemon,'state',return_value={'ActiveState':'failed','MainPID':'0'}), \
             patch.object(self.daemon,'cmd',return_value=subprocess.CompletedProcess([],0,'Result=exit-code\nExecMainStatus=1\n','')), \
             patch.object(self.daemon,'browser_process') as process:
            with self.assertRaisesRegex(ValueError,'result=exit-code, status=1'):
                self.wait()
            process.assert_not_called()

    def test_browser_readiness_times_out_without_a_firefox_process(self):
        with patch.object(self.daemon,'state',return_value={'ActiveState':'active','MainPID':'123'}), \
             patch.object(self.daemon,'browser_process',return_value=None), \
             patch.object(self.daemon.time,'monotonic',side_effect=[0,0,20]), \
             patch.object(self.daemon.time,'sleep'):
            with self.assertRaisesRegex(ValueError,'startup timeout'):
                self.wait()

    def test_browser_readiness_observes_process_after_launcher_exec(self):
        # ExitType=cgroup may keep a unit active after its main launcher exits.
        with patch.object(self.daemon,'state',return_value={'ActiveState':'active','MainPID':'0'}), \
             patch.object(self.daemon,'browser_process',return_value=321) as process:
            self.assertEqual(self.wait(),321)
            process.assert_called_once_with('demo',1000,'net:[55]',self.root,'librewolf')

    def simulated_start(self,ready_error=None,network_error=None,mode='socks',tun_error=None,
                        prepare_fault=None,existing_namespace=False,browser=None):
        d=self.daemon;runs=self.root/'runs';runs.mkdir();binary=self.root/'sing-box';binary.write_bytes(b'not executed')
        broker=object.__new__(d.Broker)
        broker.uid=os.getuid();broker.gid=os.getgid();broker.home=str(self.root);broker.user='fixture'
        broker.project=self.root;broker.last_verified={};broker.audit_counts={};broker.launch_regions={};broker.tun_sessions={}
        events=[]
        self.namespace_events=[]
        namespace_live=existing_namespace
        states={part:dict(LoadState='not-found',ActiveState='inactive',MainPID='0') for part in d.PARTS}
        def command(tool,*args,**kwargs):
            nonlocal namespace_live
            if (tool,args[:2])==('ip',('netns','add')):
                self.assertTrue((runs/'demo/unit-generation').is_file())
                if mode=='tun':self.assertEqual((runs/'demo/tun-session').read_text(),'pending\n')
                namespace_live=True
                self.namespace_events.append('add')
            if (tool,args[:2])==('ip',('netns','delete')):
                self.assertTrue(namespace_live)
                namespace_live=False
                self.namespace_events.append('delete')
            if '/usr/bin/curl' in args:
                if mode=='tun':return subprocess.CompletedProcess([],0,'8.8.8.8','')
                raise RuntimeError('IP display endpoint is unavailable')
            if '-j' in args and 'link' in args:
                if prepare_fault=='links':raise RuntimeError('link inspection failed')
                if prepare_fault=='unowned':return subprocess.CompletedProcess([],0,'[{"ifname":"lo"},{"ifname":"unknown0"}]','')
                return subprocess.CompletedProcess([],0,'[{"ifname":"lo"}]','')
            if '/usr/bin/ss' in args and prepare_fault=='listener':
                return subprocess.CompletedProcess([],0,'occupied','')
            if '/usr/bin/readlink' in args:return subprocess.CompletedProcess([],0,'net:[999999]','')
            return subprocess.CompletedProcess([],0,'','')
        def identity(name):
            self.assertTrue(namespace_live)
            if prepare_fault=='identity':raise RuntimeError('identity inspection failed')
            return 'net:[999999]'
        def launch(name,part,*args,**kwargs):
            if part=='browser':self.assertEqual(kwargs['env']['CASTOM_BROWSER'],browser or 'firefox')
            events.append(part);broker.launch_regions[name]=set()
            states[part].update(ActiveState='active',MainPID='123')
        def tunnel(name,session,target,binary):
            events.append('tun')
            self.assertEqual(session['network_mode'],'tun')
            self.assertEqual(session['external_ip_at_start'],'8.8.8.8')
            self.assertEqual(target,'net:[999999]')
            if tun_error:raise tun_error
            states['tun'].update(ActiveState='active',MainPID='123')
        def stop_browser(name):
            events.append('stop-browser');states['browser'].update(ActiveState='inactive',MainPID='0')
        def stop_network(name):
            events.append('stop-network')
            for part in ('tun','relay-netns','relay-host','dns'):states[part].update(ActiveState='inactive',MainPID='0')
        def ready(*args,**kwargs):
            events.append('wait-browser')
            if ready_error:raise ready_error
            return 321
        ep=dict(kind='SOCKS5',host='192.0.2.1',ip='192.0.2.1',port=1081,credentials=None)
        request=dict(endpoint=ep,gateway=1101,dns=d._dns.PRESETS['Cloudflare'],ip_mode='ipv4',wayland='wayland-0')
        if mode=='tun':request['network_mode']='tun'
        if browser is not None:request['browser']=browser
        with patch.multiple(d,RUNS=runs,PINROOT=self.root/'pins',BIN=binary), \
             patch.object(broker,'reap'),patch.object(d,'listener',return_value=False), \
             patch.object(d,'cmd',side_effect=command), \
             patch.object(d,'pin_programs',return_value=(self.root/'pin',{})), \
             patch.object(d,'verify',side_effect=network_error,return_value='all filters'), \
             patch.object(d,'verify_process'),patch.object(d.os,'chown'), \
             patch.multiple(broker,run_unit=Mock(side_effect=launch),wait=Mock(),start_tun=Mock(side_effect=tunnel),verify_network=Mock(return_value=('six',62002))), \
             patch.object(d,'namespace_identity',side_effect=identity),patch.object(d,'ns_exists',side_effect=lambda name:namespace_live), \
             patch.object(d,'state',side_effect=lambda name,part:dict(states[part])), \
             patch.object(d,'wait_browser',side_effect=ready), \
             patch.object(d,'stop_started_browser',side_effect=stop_browser), \
             patch.object(broker,'stop_network',side_effect=stop_network), \
             patch.object(d,'browser_present',return_value=False),patch.object(d,'pids',return_value=[]):
            try:result=broker.start('demo',request)
            except Exception as exc:return events,runs,None,exc
            return events,runs,result,None

    def test_librewolf_start_proof_records_selected_engine(self):
        events,runs,result,error=self.simulated_start(mode='tun',browser='librewolf')
        self.assertIsNone(error)
        self.assertIn('LibreWolf process started.',result)
        record=json.loads((runs/'demo/session.json').read_text())
        self.assertEqual(record['browser'],'librewolf')
        self.assertIs(record['browser_verified_at_start'],True)

    def test_normal_launch_survives_ip_service_outage_and_reports_unavailable(self):
        events,runs,result,error=self.simulated_start()
        self.assertIsNone(error)
        self.assertIn('Firefox process started.',result)
        self.assertIn('EXTERNAL_IP=unavailable',result)
        self.assertEqual(events[-2:],['browser','wait-browser'])
        session=json.loads((runs/'demo/session.json').read_text())
        self.assertIsNone(session['external_ip_at_start'])
        self.assertEqual(session['external_ip_status'],'unavailable')

    def test_managed_tun_starts_before_browser(self):
        events,runs,result,error=self.simulated_start(mode='tun')
        self.assertIsNone(error)
        self.assertEqual(events,['dns','relay-host','relay-netns','tun','browser','wait-browser'])
        self.assertEqual(json.loads((runs/'demo/session.json').read_text())['network_mode'],'tun')
        self.assertEqual((runs/'demo/tun-session').read_text().strip(),'net:[999999]')

    def test_failed_tun_readiness_never_starts_browser_or_falls_back(self):
        events,runs,result,error=self.simulated_start(mode='tun',tun_error=ValueError('TUN readiness failed'))
        self.assertEqual(str(error),'TUN readiness failed')
        self.assertEqual(events,['dns','relay-host','relay-netns','tun','stop-network'])
        self.assertIsNone(result)
        self.assertFalse((runs/'demo').exists())

    def test_tun_early_namespace_failure_cleans_owned_namespace(self):
        for fault in ('links','listener'):
            with self.subTest(fault=fault):
                if (self.root/'runs').exists():shutil.rmtree(self.root/'runs')
                events,runs,result,error=self.simulated_start(mode='tun',prepare_fault=fault)
                self.assertIsNotNone(error)
                self.assertIsNone(result)
                self.assertEqual(self.namespace_events,['add','delete'])
                self.assertEqual(events,['stop-network'])
                self.assertFalse((runs/'demo').exists())

    def test_tun_unverified_namespace_is_not_deleted(self):
        events,runs,result,error=self.simulated_start(mode='tun',prepare_fault='identity')
        self.assertIn('identity inspection failed',str(error))
        self.assertIn('cleanup incomplete',str(error))
        self.assertIn('namespace identity unverified',str(error))
        self.assertEqual(self.namespace_events,['add'])
        self.assertEqual((runs/'demo/tun-session').read_text(),'pending\n')
        self.assertEqual(events,['stop-network'])

    def test_tun_does_not_adopt_unexpected_existing_namespace(self):
        events,runs,result,error=self.simulated_start(mode='tun',prepare_fault='unowned',
                                                       existing_namespace=True)
        self.assertIn('Unexpected namespace interfaces',str(error))
        self.assertEqual(self.namespace_events,[])
        self.assertEqual(events,['stop-network'])
        self.assertFalse((runs/'demo').exists())

    def test_failed_or_timed_out_browser_stops_its_unit_and_network(self):
        for message in ('Firefox launcher exited','Firefox startup timeout'):
            with self.subTest(message=message):
                if (self.root/'runs').exists():shutil.rmtree(self.root/'runs')
                events,runs,result,error=self.simulated_start(ready_error=ValueError(message))
                self.assertEqual(str(error),message);self.assertIsNone(result)
                self.assertEqual(events[-2:],['stop-browser','stop-network'])
                self.assertFalse((runs/'demo').exists())

    def test_failure_before_browser_creation_never_stops_a_browser_unit(self):
        events,runs,result,error=self.simulated_start(network_error=ValueError('missing BPF hook'))
        self.assertEqual(str(error),'missing BPF hook')
        self.assertNotIn('browser',events);self.assertNotIn('stop-browser',events)
        self.assertEqual(events[-1],'stop-network')

    def test_reap_releases_stopped_failed_relays_without_hiding_live_services(self):
        d=self.daemon
        for fault in (None,'collected','browser-failed','network-only','live-pid','transition','reset-error'):
            with self.subTest(fault=fault):
                runs=self.root/('shutdown-'+str(fault));session=runs/'demo'
                session.mkdir(parents=True);(session/'gateway.json').write_text('{}')
                broker=object.__new__(d.Broker)
                broker.uid=os.getuid();broker.gid=os.getgid();broker.project=self.root
                broker.last_verified={'demo':1};broker.audit_counts={};broker.launch_regions={};broker.tun_sessions={}
                states={part:dict(LoadState='loaded',ActiveState='inactive' if part=='browser' else 'active',
                                  MainPID='0' if part=='browser' else '123',ControlGroup='/system.slice/'+d.unit('demo',part))
                        for part in d.PARTS}
                if fault=='browser-failed':states['browser']['ActiveState']='failed'
                if fault=='network-only':states['browser'].update(ActiveState='active',MainPID='456')
                events=[]
                def command(tool,*args,**kwargs):
                    self.assertEqual(tool,'systemctl')
                    if args[0]=='list-units':return subprocess.CompletedProcess([],0,'','')
                    self.assertIn(args[0],('stop','reset-failed'))
                    part=next(part for part in d.PARTS if d.unit('demo',part)==args[1])
                    events.append((args[0],part))
                    if args[0]=='stop':
                        # The observed socat SIGTERM handler exits with 128 + 15.
                        states[part].update(ActiveState='failed' if part.startswith('relay-') else 'inactive',
                                            MainPID='0',Result='exit-code' if part.startswith('relay-') else 'success',
                                            ExecMainCode='1',ExecMainStatus='143' if part.startswith('relay-') else '0')
                        if part=='relay-netns' and fault=='live-pid':states[part]['MainPID']='123'
                        if part=='relay-netns' and fault=='transition':states[part]['ActiveState']='deactivating'
                    else:
                        self.assertEqual(states[part]['MainPID'],'0')
                        self.assertIn(states[part]['ActiveState'],('inactive','failed'))
                        if part=='relay-netns' and fault=='reset-error':
                            return subprocess.CompletedProcess([],1,'','reset-failed refused')
                        states[part].update(ActiveState='inactive',Result='success')
                        if part=='relay-netns' and fault=='collected':
                            # --collect can unload the stopped unit before reset-failed runs.
                            states[part]['LoadState']='not-found'
                            return subprocess.CompletedProcess([],1,'','Unit was unloaded')
                    return subprocess.CompletedProcess([],0,'','')
                with patch.object(d,'RUNS',runs),patch.object(d,'state',side_effect=lambda name,part:dict(states[part])), \
                     patch.object(d,'pids',return_value=[456] if fault=='network-only' else []), \
                     patch.object(d,'cleanup_pins') as cleanup,patch.object(d,'cmd',side_effect=command):
                    if fault=='network-only':
                        broker.stop_network('demo')
                        self.assertTrue(session.is_dir())
                        self.assertFalse((session/'gateway.json').exists())
                        self.assertEqual(states['browser']['ActiveState'],'active')
                        self.assertEqual(states['browser']['MainPID'],'456')
                        self.assertTrue(all(states[part]['ActiveState']=='inactive' for part in ('relay-netns','relay-host','dns')))
                        self.assertFalse(any(part=='browser' for action,part in events))
                        cleanup.assert_not_called()
                        with self.assertRaises(ValueError):d.idle('demo')
                        continue
                    broker.reap()
                    if fault in (None,'collected','browser-failed'):
                        self.assertFalse(session.exists())
                        d.idle('demo')
                        expected={('stop',part) for part in ('tun','relay-netns','relay-host','dns')} | {('reset-failed',part) for part in ('relay-netns','relay-host')}
                        if fault=='browser-failed':expected.add(('reset-failed','browser'))
                        self.assertEqual(set(events),expected)
                        self.assertEqual([part for action,part in events if action=='stop'],['tun','relay-netns','relay-host','dns'])
                        cleanup.assert_called_once_with('demo')
                    else:
                        self.assertTrue((session/'gateway.json').is_file())
                        cleanup.assert_not_called()
                        if fault!='reset-error':self.assertNotIn(('reset-failed','relay-netns'),events)
                        with self.assertRaises(ValueError):d.idle('demo')

    def test_explicit_stop_clears_orphan_failure_only_after_all_idle_checks(self):
        d=self.daemon
        for fault in (None,'pin','namespace-pid','active-browser','service-pid','run-file','run-symlink'):
            with self.subTest(fault=fault):
                base=self.root/('orphan-'+str(fault));runs=base/'runs';pins=base/'pins'
                runs.mkdir(parents=True);pins.mkdir()
                if fault=='pin':(pins/'demo').mkdir()
                if fault=='run-file':(runs/'demo').write_text('not a managed directory')
                if fault=='run-symlink':(runs/'demo').symlink_to(base,target_is_directory=True)
                broker=object.__new__(d.Broker)
                states={part:dict(LoadState='loaded',ActiveState='failed' if part.startswith('relay-') else 'inactive',MainPID='0')
                        for part in d.PARTS}
                if fault=='active-browser':states['browser']['ActiveState']='active'
                if fault=='service-pid':states['browser']['MainPID']='123'
                before={part:dict(value) for part,value in states.items()}
                def command(tool,*args,**kwargs):
                    self.assertEqual((tool,args[0]),('systemctl','reset-failed'))
                    part=next(part for part in d.PARTS if d.unit('demo',part)==args[1])
                    self.assertTrue(part.startswith('relay-'))
                    states[part]['ActiveState']='inactive'
                    return subprocess.CompletedProcess([],0,'','')
                with patch.multiple(d,RUNS=runs,PINROOT=pins), \
                     patch.object(d,'state',side_effect=lambda name,part:dict(states[part])), \
                     patch.object(d,'pids',return_value=[123] if fault=='namespace-pid' else []), \
                     patch.object(d,'cmd',side_effect=command) as execute:
                    if fault is None:
                        broker.stop_network('demo')
                        d.idle('demo')
                        self.assertEqual(execute.call_count,2)
                    else:
                        with self.assertRaises(ValueError):broker.stop_network('demo')
                        execute.assert_not_called()
                        self.assertEqual(states,before)

    def test_new_generations_do_not_reuse_stopped_but_loaded_transient_units(self):
        d=self.daemon
        runs=self.root/'unit-generations'
        runs.mkdir()
        legacy='castom-firefox4-dns-demo.service'
        with patch.object(d,'RUNS',runs):
            self.assertEqual(d.unit('demo','dns'),legacy)
            seen=set()
            for _ in range(3):
                (runs/'demo').mkdir()
                token=d.begin_unit_token('demo')
                self.assertEqual(len(token),24)
                self.assertRegex(token,r'[0-9a-f]{24}')
                names=tuple(d.unit('demo',part) for part in d.PARTS)
                self.assertTrue(all(name.endswith('-'+token+'.service') for name in names))
                self.assertFalse(set(names)&seen)
                seen.update(names)
                self.assertEqual(d.unit('demo','dns'),'castom-firefox4-dns-demo-'+token+'.service')
                shutil.rmtree(runs/'demo')
            self.assertEqual(d.unit('demo','dns'),legacy)

    def test_corrupt_or_symlink_generation_fails_closed(self):
        d=self.daemon
        runs=self.root/'bad-generation'
        (runs/'demo').mkdir(parents=True)
        with patch.object(d,'RUNS',runs):
            d.begin_unit_token('demo')
            marker=runs/'demo/unit-generation'
            marker.chmod(0o644)
            with self.assertRaisesRegex(ValueError,'protected unit generation'):
                d.unit('demo','dns')
            marker.unlink()
            marker.symlink_to(self.root/'not-a-generation')
            with self.assertRaises(OSError):
                d.unit('demo','dns')

    def test_loaded_transient_cannot_be_redefined_even_when_inactive(self):
        d=self.daemon
        broker=object.__new__(d.Broker)
        broker.uid=os.getuid();broker.gid=os.getgid()
        previous=dict(LoadState='loaded',ActiveState='inactive',MainPID='0')
        with patch.object(d,'state',return_value=previous),patch.object(d,'cmd') as command:
            with self.assertRaisesRegex(ValueError,'already loaded'):
                broker.run_unit('demo','relay-netns',[],['/usr/bin/true'],restricted=False)
            command.assert_not_called()

    def test_old_active_generation_blocks_relaunch_without_a_marker(self):
        d=self.daemon
        old='castom-firefox4-dns-demo-'+'a'*24+'.service'
        different='castom-firefox4-dns-demo2-'+'b'*24+'.service'
        def result(line):
            return subprocess.CompletedProcess([],0,line+' loaded active running description\\n','')
        with patch.object(d,'cmd',return_value=result(old)):
            with self.assertRaisesRegex(ValueError,'Old profile unit still running'):
                d.reject_orphan_units('demo')
        with patch.object(d,'cmd',return_value=result(different)):
            d.reject_orphan_units('demo')

    def test_partial_browser_unit_creation_is_stopped_on_launch_failure(self):
        d=self.daemon
        broker=object.__new__(d.Broker)
        broker.uid=os.getuid();broker.gid=os.getgid()
        missing=dict(LoadState='not-found',ActiveState='inactive',MainPID='0')
        running=dict(LoadState='loaded',ActiveState='active',MainPID='123')
        stopped=dict(LoadState='loaded',ActiveState='inactive',MainPID='0')
        timeout=subprocess.TimeoutExpired('systemd-run',30)
        for states in ([missing,running,stopped],[missing,missing,missing]):
            with self.subTest(states=states):
                with patch.object(d,'state',side_effect=states), \
                     patch.object(d,'cmd',side_effect=[timeout,subprocess.CompletedProcess([],0,'','')]) as command:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        broker.run_unit('demo','browser',[],['/usr/bin/true'],restricted=False)
                    self.assertEqual(command.call_count,2 if states[1]==running else 1)
                    if states[1]==running:
                        self.assertEqual(command.call_args.args,
                                         ('systemctl','stop',d.unit('demo','browser')))
        with patch.object(d,'state',return_value=running),patch.object(d,'cmd') as command:
            with self.assertRaisesRegex(ValueError,'already loaded'):
                broker.run_unit('demo','browser',[],['/usr/bin/true'],restricted=False)
            command.assert_not_called()

    def test_gateway_ports_are_reserved_in_both_directions(self):
        d=self.daemon
        runs=self.root/'reservation';other=runs/'other';other.mkdir(parents=True)
        session=dict(gateway=1103,upstream=1102,upstream_ip='127.0.0.1')
        (other/'session.json').write_text(json.dumps(session))
        with patch.object(d,'RUNS',runs),patch.object(d,'cmd') as command:
            for address,port,gateway,message in (
                ('127.0.0.1',1103,1104,'Upstream points at a managed gateway'),
                ('127.0.0.1',1096,1103,'Gateway port reserved by another managed session'),
                ('192.0.2.1',1080,1102,'Gateway port reserved as another managed upstream'),
                ('127.0.0.1',1096,1102,'Gateway port reserved as another managed upstream'),
            ):
                with self.subTest(address=address,port=port,gateway=gateway):
                    with self.assertRaisesRegex(ValueError,message):
                        d.check_port_reservations(address,port,gateway)
            d.check_port_reservations('127.0.0.1',1102,1104)
            d.check_port_reservations('192.0.2.1',1103,1104)
            session['upstream_ip']='192.0.2.1'
            (other/'session.json').write_text(json.dumps(session))
            d.check_port_reservations('127.0.0.1',1096,1102)
            command.assert_not_called()

    def test_rpc_deadline_bounds_fragmented_requests(self):
        d=self.daemon;conn=Mock()
        conn.recv.side_effect=[b'{',b'"',b'o']
        with patch.object(d.time,'monotonic',side_effect=[0,0,1,2,3]):
            with self.assertRaisesRegex(ValueError,'read deadline'):
                d.receive(conn)
        self.assertEqual([x.args[0] for x in conn.settimeout.call_args_list],[3,2,1])
        self.assertEqual(conn.recv.call_count,3)
        conn.reset_mock()
        conn.recv.side_effect=[b'{"op":',b'"ping"}\n']
        with patch.object(d.time,'monotonic',side_effect=[0,0,1,2]):
            self.assertEqual(d.receive(conn),{'op':'ping'})

    def test_rpc_rejects_ambiguous_or_malformed_json(self):
        d=self.daemon
        for data in (b'{"op":"ping","op":"start"}\n',
                     b'{"a":{"b":1,"b":2}}\n',b'{"a":NaN}\n',b'{"a":Infinity}\n',
                     b'{}\n{}\n',b'x'*16385,b'no newline'):
            with self.subTest(data=data[:60]):
                conn=Mock();conn.recv.side_effect=[data,b'']
                with self.assertRaises((ValueError,UnicodeError)):
                    d.receive(conn)
        conn=Mock()
        broker=Mock(uid=1000)
        broker.dispatch.side_effect=ValueError(chr(0xd800))
        with patch.object(d,'peer_uid',return_value=1000),patch.object(d,'receive',return_value={'op':'ping'}):
            d.handle(conn,broker)
        self.assertEqual(json.loads(conn.sendall.call_args.args[0]),
                         {'ok':False,'error':chr(0xd800)})
        self.assertEqual(conn.settimeout.call_count,2)

    def test_log_query_includes_fixed_and_all_generation_names(self):
        d=self.daemon
        broker=object.__new__(d.Broker)
        broker.project=self.root
        captured=[]
        def command(tool,*args,**kwargs):
            captured.append((tool,args))
            return subprocess.CompletedProcess([],0,'old/new journal','')
        with patch.object(d,'cmd',side_effect=command):
            self.assertEqual(broker.dispatch({'op':'journal','name':'demo',
                'project':str(self.root),'storage_layout':2}),'old/new journal')
        self.assertEqual(captured[0][0],'journalctl')
        arguments=captured[0][1]
        self.assertIn('castom-firefox4-dns-demo.service',arguments)
        self.assertIn('castom-firefox4-dns-demo-'+'?'*24+'.service',arguments)


if __name__=='__main__':unittest.main()
