"""Model the controller-owned worker lifecycle without systemd or root."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from tests.runtime.test_mount_aliases import D


class ManagedTun(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.run=self.root/'demo';self.run.mkdir()
        self.marker=self.run/'unit-generation';self.marker.write_text('a'*24+'\n');self.marker.chmod(0o600)
        runs=patch.object(D,'RUNS',self.root);runs.start();self.addCleanup(runs.stop)
        self.broker=object.__new__(D.Broker)
        self.broker.uid=1000;self.broker.gid=1000;self.broker.home='/home/demo'
        self.broker.project=Path('/home/demo/project')
        self.broker.tun_sessions={};self.broker.last_verified={};self.broker.launch_regions={};self.broker.audit_counts={}
        self.session=dict(network_mode='tun',dns=D._dns.PRESETS['Cloudflare'],ip_mode='dual',external_ip_at_start='8.8.8.8')

    def test_dedicated_worker_config_routes_and_readiness_order(self):
        for mode in ('dual','ipv4'):
            with self.subTest(mode=mode):
                self.broker.tun_sessions.clear()
                events=[]
                session=dict(self.session,ip_mode=mode)
                def command(tool,*args,**kw):
                    events.append((tool,args))
                    return SimpleNamespace(stdout='')
                def ready(*args,**kw):
                    events.append(('wait',args))
                def verify(*args,**kw):
                    events.append(('verify-process',args))
                    return (123,'b'*32),62001
                def readiness(*args,**kw):
                    events.append(('ready',args))
                    args[5]()
                    return '8.8.8.8'
                with patch.object(D,'namespace_identity',return_value='net:[789]'), \
                     patch.object(D,'state',return_value=dict(LoadState='not-found',ActiveState='inactive',MainPID='0')), \
                     patch.object(D,'protected_roots',return_value={'home'}),patch.object(D,'mount_table',return_value=[]), \
                     patch.object(D,'private_regions',return_value={'region'}), \
                     patch.object(D,'tun_properties',return_value=(['DynamicUser=yes'],[str(D.BIN),'run','-c','credential'])) as props, \
                     patch.object(D,'cmd',side_effect=command),patch.object(self.broker,'wait',side_effect=ready), \
                     patch.object(self.broker,'verify_gateway',return_value=('six',62002)), \
                     patch.object(D,'verify_tun_process',side_effect=verify), \
                     patch.object(self.broker,'verify_tun',side_effect=lambda *a:events.append(('audit',a))), \
                     patch.object(D,'wait_tun_readiness',side_effect=readiness):
                    self.assertEqual(self.broker.start_tun('demo',session,'net:[789]',D.BIN),62001)
                self.assertFalse((self.run/'tun.json').exists())
                self.assertEqual(self.broker.tun_sessions['demo']['uid'],62001)
                self.assertEqual([e[0] for e in events],['systemd-run','wait','verify-process']+
                                 ['ip']*(2 if mode=='dual' else 1)+['audit','ready','audit'])
                self.assertIn('--unit='+D.unit('demo','tun'),events[0][1])
                for event,family in zip([e for e in events if e[0]=='ip'],['-4','-6']):
                    self.assertEqual(event[1],(family,'-n',D.ns('demo'),'route','add','default','dev','tun0'))
                self.assertEqual(props.call_args.args[-1],D.BIN)

    def test_udp_proof_after_tcp_readiness_and_before_success(self):
        for fail in (True,False):
            with self.subTest(fail=fail):
                session=dict(self.session,protocol='SOCKS5',udp_mode='uot-v2')
                events=[]
                def udp_ready(*args):
                    events.append('udp')
                    self.assertNotIn('udp_verified_at_start',session)
                    args[5]()
                    if fail:raise ValueError('UDP readiness failed')
                with patch.object(D,'namespace_identity',return_value='net:[789]'), \
                     patch.object(D,'state',return_value=dict(LoadState='not-found',ActiveState='inactive',MainPID='0')), \
                     patch.object(D,'protected_roots',return_value={'home'}),patch.object(D,'mount_table',return_value=[]), \
                     patch.object(D,'private_regions',return_value={'region'}), \
                     patch.object(D,'tun_properties',return_value=([],[str(D.BIN)])), \
                     patch.object(D,'cmd',return_value=SimpleNamespace(stdout='')) as command,patch.object(self.broker,'wait'), \
                     patch.object(self.broker,'verify_gateway',return_value=('six',62002)), \
                     patch.object(D,'verify_tun_process',return_value=((123,'b'*32),62001)), \
                     patch.object(self.broker,'verify_tun'), \
                     patch.object(D,'wait_tun_readiness',side_effect=lambda *a,**kw:events.append('tcp')), \
                     patch.object(D,'wait_tun_udp_readiness',side_effect=udp_ready):
                    if fail:
                        with self.assertRaisesRegex(ValueError,'UDP readiness failed'):
                            self.broker.start_tun('demo',session,'net:[789]',D.BIN)
                        self.assertNotIn('udp_verified_at_start',session)
                        (self.run/'tun.json').unlink()
                    else:
                        self.assertEqual(self.broker.start_tun('demo',session,'net:[789]',D.BIN),62001)
                        self.assertIs(session['udp_verified_at_start'],True)
                        self.assertFalse((self.run/'tun.json').exists())
                self.assertEqual(events,['tcp','udp'])
                self.assertEqual(command.call_args_list[1].args,
                                 ('ip','-4','-n',D.ns('demo'),'rule','add',*D.LINK_LOCAL_RULE))
                self.assertEqual(command.call_args_list[2].args[4:6],('route','add'))
                self.assertEqual(self.broker.tun_sessions['demo']['udp_mode'],'uot-v2')

    def test_audit_worker_loss_stops_entire_network(self):
        for mode,states in [('tun',None),('socks',{'ActiveState':'active','MainPID':'123'})]:
            with patch.object(self.broker,'verify_gateway',return_value=('six',62002)), \
                 patch.object(self.broker,'verify_tun',side_effect=ValueError('worker lost')), \
                 patch.object(D,'state',return_value=states), \
                 patch.object(self.broker,'stop_network') as stop:
                with self.assertRaisesRegex(ValueError,'network stopped'):
                    self.broker.verify_network('demo',dict(self.session,network_mode=mode))
                stop.assert_called_once_with('demo')

    def test_removed_link_local_rule_stops_udp_network(self):
        session=dict(self.session,udp_mode='uot-v2',udp_verified_at_start=True)
        self.broker.tun_sessions['demo']=dict(net='net:[789]',gateway_uid=62002,udp_mode='uot-v2')
        with patch.object(self.broker,'verify_gateway',return_value=('six',62002)), \
                patch.object(D,'namespace_identity',return_value='net:[789]'), \
                patch.object(D,'state',return_value={'ActiveState':'active'}), \
                patch.object(D,'verify_tun_topology'), patch.object(self.broker,'stop_network') as stop, \
                patch.object(D,'cmd',return_value=SimpleNamespace(stdout='[]')) as command:
            with self.assertRaisesRegex(ValueError,'network stopped'):
                self.broker.verify_network('demo',session)
            command.assert_called_once_with('ip','-j','-4','-n',D.ns('demo'),'rule','show')
            stop.assert_called_once_with('demo')

    def test_audit_compares_record_and_namespace_routes(self):
        record=dict(net='net:[789]',regions={'region'},digest='c'*64,invocation=(123,'b'*32),
                    uid=62001,gateway_uid=62002,binary=D.BIN)
        self.broker.tun_sessions['demo']=record
        with patch.object(D,'namespace_identity',return_value=record['net']), \
             patch.object(D,'state',return_value={'ActiveState':'active'}), \
             patch.object(D,'verify_tun_topology') as topology, \
             patch.object(D,'verify_tun_process',return_value=(record['invocation'],record['uid'])) as verify:
            self.assertEqual(self.broker.verify_tun('demo',self.session,62002),62001)
            topology.assert_called_once_with('demo','dual')
            self.assertEqual(verify.call_args.args[-2:],(record['invocation'],D.BIN))
            with self.assertRaisesRegex(ValueError,'gateway identity'):
                self.broker.verify_tun('demo',self.session,62003)
            verify.return_value=((123,'d'*32),62001)
            with self.assertRaisesRegex(ValueError,'identity changed'):
                self.broker.verify_tun('demo',self.session,62002)
            topology.side_effect=ValueError('route changed')
            with self.assertRaisesRegex(ValueError,'route changed'):
                self.broker.verify_tun('demo',self.session,62002)

    def test_browser_presence_excludes_only_exact_network_cgroups(self):
        token='a'*24
        def state(name,part):
            return dict(ActiveState='inactive' if part=='browser' else 'active',MainPID='0',
                        ControlGroup='/system.slice/'+D.unit(name,part))
        groups={100:'0::/system.slice/castom-firefox4-relay-netns-demo-'+token+'.service',
                101:'0::/system.slice/castom-firefox4-tun-demo-'+token+'.service',
                102:'0::/system.slice/castom-firefox4-tun-demo-'+'b'*24+'.service'}
        def read(path):
            return groups[int(path.parent.name)]
        with patch.object(D,'state',side_effect=state),patch.object(D.Path,'read_text',read):
            # Keep the protected generation marker read real: unit_token uses os.open.
            with patch.object(D,'pids',return_value=[100,101]):
                self.assertFalse(D.browser_present('demo'))
            with patch.object(D,'pids',return_value=[100,101,102]):
                self.assertTrue(D.browser_present('demo'))

    def test_cleanup_deletes_only_owned_empty_namespace(self):
        (self.run/'tun-session').write_text('net:[789]\n')
        calls=[]
        with patch.object(D,'pids',return_value=[]),patch.object(D,'reset_stopped_unit'), \
             patch.object(D,'idle'),patch.object(D,'ns_exists',side_effect=[True,False]), \
             patch.object(D,'namespace_identity',return_value='net:[999]'),patch.object(D,'reject_orphan_units'), \
             patch.object(D,'cmd') as command,patch.object(D,'cleanup_pins'):
            with self.assertRaisesRegex(ValueError,'namespace changed'):
                self.broker.remove_run('demo')
            command.assert_not_called()
            self.assertTrue(self.run.exists())
        with patch.object(D,'pids',return_value=[]),patch.object(D,'reset_stopped_unit'), \
             patch.object(D,'idle'),patch.object(D,'ns_exists',side_effect=[True,False]), \
             patch.object(D,'namespace_identity',return_value='net:[789]'), \
             patch.object(D,'reject_orphan_units'),patch.object(D,'cmd') as command,patch.object(D,'cleanup_pins'):
            self.broker.remove_run('demo')
            command.assert_called_once_with('ip','netns','delete',D.ns('demo'))
            self.assertFalse(self.run.exists())


if __name__=='__main__':
    unittest.main(verbosity=2)
