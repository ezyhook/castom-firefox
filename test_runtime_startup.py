"""Current controller startup outcomes without host services or network traffic."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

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

    def test_readiness_requires_firefox_owner_and_exact_namespace(self):
        proc=self.root/'proc';proc.mkdir()
        fixtures=((11,1001,'net:[55]','firefox'),(12,1000,'net:[66]','firefox'),
                  (13,1000,'net:[55]','bash'),(14,1000,'net:[55]','firefox-bin'))
        for pid,uid,namespace,executable in fixtures:
            folder=proc/str(pid);(folder/'ns').mkdir(parents=True)
            (folder/'status').write_text('Uid:\t'+('\t'.join([str(uid)]*4))+'\n')
            (folder/'exe').symlink_to('/app/lib/firefox/'+executable)
            (folder/'ns/net').symlink_to(namespace)
        real_path=Path
        def mapped(value):return proc if value=='/proc' else real_path(value)
        with patch.object(self.daemon,'Path',side_effect=mapped),patch.object(self.daemon,'pids',return_value=[11,12,13]):
            self.assertIsNone(self.daemon.firefox_process('demo',1000,'net:[55]'))
        with patch.object(self.daemon,'Path',side_effect=mapped),patch.object(self.daemon,'pids',return_value=[11,12,13,14]):
            self.assertEqual(self.daemon.firefox_process('demo',1000,'net:[55]'),14)

    def test_browser_early_failure_has_service_exit_details(self):
        with patch.object(self.daemon,'state',return_value={'ActiveState':'failed','MainPID':'0'}), \
             patch.object(self.daemon,'cmd',return_value=subprocess.CompletedProcess([],0,'Result=exit-code\nExecMainStatus=1\n','')), \
             patch.object(self.daemon,'firefox_process') as process:
            with self.assertRaisesRegex(ValueError,'result=exit-code, status=1'):
                self.daemon.wait_browser('demo',1000,'net:[55]')
            process.assert_not_called()

    def test_browser_readiness_times_out_without_a_firefox_process(self):
        with patch.object(self.daemon,'state',return_value={'ActiveState':'active','MainPID':'123'}), \
             patch.object(self.daemon,'firefox_process',return_value=None), \
             patch.object(self.daemon.time,'monotonic',side_effect=[0,0,20]), \
             patch.object(self.daemon.time,'sleep'):
            with self.assertRaisesRegex(ValueError,'startup timeout'):
                self.daemon.wait_browser('demo',1000,'net:[55]')

    def test_browser_readiness_observes_process_after_launcher_exec(self):
        # ExitType=cgroup may keep a unit active after its main launcher exits.
        with patch.object(self.daemon,'state',return_value={'ActiveState':'active','MainPID':'0'}), \
             patch.object(self.daemon,'firefox_process',return_value=321) as process:
            self.assertEqual(self.daemon.wait_browser('demo',1000,'net:[55]'),321)
            process.assert_called_once_with('demo',1000,'net:[55]')

    def simulated_start(self,ready_error=None,network_error=None):
        d=self.daemon;runs=self.root/'runs';runs.mkdir();binary=self.root/'sing-box';binary.write_bytes(b'not executed')
        broker=object.__new__(d.Broker)
        broker.uid=os.getuid();broker.gid=os.getgid();broker.home=str(self.root);broker.user='fixture'
        broker.project=self.root;broker.last_verified={};broker.audit_counts={};broker.launch_regions={}
        events=[]
        def command(tool,*args,**kwargs):
            if '/usr/bin/curl' in args:raise RuntimeError('IP display endpoint is unavailable')
            if '-j' in args and 'link' in args:return subprocess.CompletedProcess([],0,'[{"ifname":"lo"}]','')
            if '/usr/bin/readlink' in args:return subprocess.CompletedProcess([],0,'net:[999999]','')
            return subprocess.CompletedProcess([],0,'','')
        def launch(name,part,*args,**kwargs):
            events.append(part);broker.launch_regions[name]=set()
        def ready(*args,**kwargs):
            events.append('wait-browser')
            if ready_error:raise ready_error
            return 321
        ep=dict(kind='SOCKS5',host='192.0.2.1',ip='192.0.2.1',port=1081,credentials=None)
        request=dict(endpoint=ep,gateway=1101,dns=d._dns.PRESETS['Cloudflare'],ip_mode='ipv4',wayland='wayland-0')
        with patch.multiple(d,RUNS=runs,PINROOT=self.root/'pins',BIN=binary), \
             patch.object(broker,'reap'),patch.object(d,'idle'),patch.object(d,'listener',return_value=False), \
             patch.object(d,'ns_exists',return_value=True),patch.object(d,'cmd',side_effect=command), \
             patch.object(d,'pin_programs',return_value=(self.root/'pin',{})), \
             patch.object(d,'verify',side_effect=network_error,return_value='all filters'), \
             patch.object(d,'verify_process'),patch.object(d.os,'chown'), \
             patch.object(broker,'run_unit',side_effect=launch),patch.object(broker,'wait'), \
             patch.object(d,'state',return_value={'ActiveState':'active'}), \
             patch.object(d,'wait_browser',side_effect=ready), \
             patch.object(d,'stop_started_browser',side_effect=lambda name:events.append('stop-browser')), \
             patch.object(broker,'stop_network',side_effect=lambda name:events.append('stop-network')), \
             patch.object(d,'browser_present',return_value=False),patch.object(d,'pids',return_value=[]):
            try:result=broker.start('demo',request)
            except Exception as exc:return events,runs,None,exc
            return events,runs,result,None

    def test_normal_launch_survives_ip_service_outage_and_reports_unavailable(self):
        events,runs,result,error=self.simulated_start()
        self.assertIsNone(error)
        self.assertIn('Firefox process started.',result)
        self.assertIn('EXTERNAL_IP=unavailable',result)
        self.assertEqual(events[-2:],['browser','wait-browser'])
        session=json.loads((runs/'demo/session.json').read_text())
        self.assertIsNone(session['external_ip_at_start'])
        self.assertEqual(session['external_ip_status'],'unavailable')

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


if __name__=='__main__':unittest.main()
