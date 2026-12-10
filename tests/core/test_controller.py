import importlib.util
import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
import manage as m
import backend as b

spec=importlib.util.spec_from_file_location('controller',Path(__file__).parent/'system/daemon.py')
d=importlib.util.module_from_spec(spec); spec.loader.exec_module(d)


def ep(**kw):
    return dict(dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1096,credentials=None),**kw)

def good(**kw):
    return dict(dict(op='start',name='us',endpoint=ep(),gateway=1102,wayland='wayland-0',dns=d._dns.PRESETS['Cloudflare'],ip_mode='dual'),**kw)


class ControllerTests(unittest.TestCase):
    def test_request_validation(self):
        self.assertEqual(d.validate(good()),('start','us'))
        for req in [good(name='../x'),good(name='x.service'),good(name='test'),good(name='x;id'),good(endpoint=ep(port=0)),good(endpoint=ep(ip='::1')),good(endpoint=ep(port=True)),good(gateway='1102'),good(gateway=1096),good(endpoint=ep(port=1102)),good(wayland='/tmp/evil'),good(wayland='wayland-0\n'),good(command='id'),good(user=0),{'op':'exec','name':'us'},{'op':'ping','uid':0},{'op':'probe','upstream':1090}]:
            with self.subTest(req=req),self.assertRaises(ValueError):
                d.validate(req)
        self.assertEqual(d.validate(good(endpoint=ep(host='example.com',ip='8.8.8.8',kind='HTTPS',port=443,credentials={'user':'u','password':'p'}))),('start','us'))

    def test_peer_uid_and_framing(self):
        a,b=socket.socketpair()
        with a,b:
            self.assertEqual(d.peer_uid(a),os.getuid())
            b.sendall(b'{"op":"ping"}\n')
            self.assertEqual(d.receive(a),{'op':'ping'})

    def test_unauthorized_peer(self):
        broker=MagicMock(); broker.uid=os.getuid()+1
        a,b=socket.socketpair()
        with a,b:
            b.sendall(b'{"op":"ping"}\n')
            d.handle(a,broker)
            self.assertFalse(json.loads(b.recv(4096))['ok'])
        broker.dispatch.assert_not_called()

    def test_authorized_peer(self):
        broker=MagicMock(); broker.uid=os.getuid(); broker.dispatch.return_value={'version':'5.2'}
        a,b=socket.socketpair()
        with a,b:
            b.sendall(b'{"op":"ping"}\n')
            d.handle(a,broker)
            self.assertEqual(json.loads(b.recv(4096)),{'ok':True,'result':{'version':'5.2'}})

    def test_oversized_request(self):
        a,b=socket.socketpair()
        with a,b:
            b.sendall(b'x'*16385)
            with self.assertRaises(ValueError): d.receive(a)

    def test_no_root_unit_and_fixed_dependencies(self):
        obj=object.__new__(d.Broker); obj.uid=1000; obj.gid=1000
        with patch.object(d,'cmd') as command:
            obj.run_unit('us','relay-host',[],['/usr/bin/socat','fixed'])
        args=command.call_args.args
        self.assertIn('--property=User=1000',args)
        self.assertIn('--property=CapabilityBoundingSet=',args)
        self.assertIn('--property=BindsTo=castom-firefoxd.service castom-firefox4-dns-us.service',args)
        self.assertEqual(args[-3:],('--','/usr/bin/socat','fixed'))

    def test_idle_denies_active_or_remaining_pids(self):
        with patch.object(d,'state',return_value={'ActiveState':'active','MainPID':'1'}):
            with self.assertRaisesRegex(ValueError,'not confirmed inactive'):d.idle('us')
        with patch.object(d,'state',return_value={'ActiveState':'inactive','MainPID':'0'}),patch.object(d,'pids',return_value=[123]):
            with self.assertRaisesRegex(ValueError,'still has processes'):d.idle('us')
        with patch.object(d,'state',return_value={'ActiveState':'inactive','MainPID':'0'}),patch.object(d,'pids',return_value=[]):
            d.idle('us')

    def test_bpf_exact_hooks(self):
        ids={n:i+10 for i,n in enumerate(d.HOOKS)}
        rows='ID AttachType Name\n1 cgroup_inet_ingress sd_fw_ingress\n2 cgroup_inet_egress sd_fw_egress\n'+''.join(f'{ids[n]} {h} {n}\n' for n,h in d.HOOKS.items())
        with patch.object(d,'state',return_value={'ControlGroup':'/system.slice/castom-firefox4-dns-us.service'}),patch.object(d,'cmd',return_value=subprocess.CompletedProcess([],0,rows,'')):
            self.assertEqual(d.verify('us',ids),rows)
            with self.assertRaises(ValueError):d.verify('us',{**ids,'cf_connect4':99})

    def test_reject_unowned_stop(self):
        obj=object.__new__(d.Broker)
        with tempfile.TemporaryDirectory() as td,patch.object(d,'RUNS',Path(td)),patch.object(d,'cmd') as cmd:
            with self.assertRaisesRegex(ValueError,'Not a v5.5 session'):obj.stop_network('us')
            cmd.assert_not_called()

    def test_gateway_listener_ownership(self):
        with patch.object(d,'state',return_value={'MainPID':'123'}),patch.object(d,'cmd',return_value=subprocess.CompletedProcess([],0,'LISTEN 0 4096 127.0.0.1:1102 0.0.0.0:* users:(("sing-box",pid=123,fd=6))\n','')):
            self.assertTrue(d.gateway_ready('us',1102))
        with patch.object(d,'state',return_value={'MainPID':'124'}),patch.object(d,'cmd',return_value=subprocess.CompletedProcess([],0,'LISTEN 0 4096 127.0.0.1:1102 0.0.0.0:* users:(("sing-box",pid=123,fd=6))\n','')):
            self.assertFalse(d.gateway_ready('us',1102))

    def test_maintenance_no_sudo(self):
        with patch.object(m,'call') as call:
            m.idle('us')
            call.assert_called_once_with('idle',name='us')
        self.assertEqual(b.maintenance_args('archive','us')[-2:],['archive','us'])
        self.assertNotIn('sudo',b.maintenance_args('archive','us'))

    def test_reap_only_after_browser_gone(self):
        obj=object.__new__(d.Broker)
        with tempfile.TemporaryDirectory() as td,patch.object(d,'RUNS',Path(td)),patch.object(d,'PINROOT',Path(td)/'pins'):
            (Path(td)/'us').mkdir()
            with patch.object(d,'browser_present',return_value=True),patch.object(obj,'stop_network') as stop:
                obj.reap();stop.assert_not_called()
            with patch.object(d,'browser_present',return_value=False),patch.object(d,'pids',return_value=[]),patch.object(obj,'stop_network') as stop,patch.object(d,'cleanup_pins'):
                obj.reap();stop.assert_called_once_with('us')
                self.assertFalse((Path(td)/'us').exists())

    def test_start_gate_order_and_browser_after_proxy(self):
        broker=object.__new__(d.Broker)
        broker.uid=1000;broker.gid=1000;broker.home='/home/testuser';broker.user='testuser';broker.project=Path('/srv/test/castom_firefox')
        with tempfile.TemporaryDirectory() as td,patch.object(d,'RUNS',Path(td)),patch.object(d,'PINROOT',Path(td)/'pins'):
            runpath=Path(td)/'us'
            events=[]
            def rununit(name,part,props,args,**kw):
                events.append(part)
                if part=='dns':
                    self.assertFalse((runpath/'verified').exists())
                    self.assertIn('LoadCredential=gateway.json:'+str(runpath/'gateway.json'),props)
                    self.assertEqual((runpath/'gateway.json').stat().st_mode & 0o777,0o600)
                elif part=='relay-host':
                    self.assertTrue((runpath/'verified').exists())
                    self.assertFalse((runpath/'gateway.json').exists())
                elif part=='browser':
                    self.assertTrue((runpath/'session.json').exists())
                    self.assertIn('NetworkNamespacePath=/run/netns/castom-firefox4-us',props)
                    self.assertFalse(kw['restricted'])
            def fakecmd(tool,*args,**kwargs):
                text=''
                if tool=='ip' and '-j' in args: text='[{"ifname":"lo"}]'
                elif '/usr/bin/readlink' in args: text='net:[12345]\n'
                elif '/usr/bin/curl' in args: events.append('proxy-test'); text='192.0.2.42\n'
                return subprocess.CompletedProcess([],0,text,'')
            def fakeverify(*args):
                self.assertFalse((runpath/'verified').exists());events.append('verify');return 'six filters'
            with patch.object(broker,'reap'),patch.object(d,'idle'),patch.object(d,'listener',side_effect=[True,False]),patch.object(d,'ns_exists',return_value=True),patch.object(d,'cmd',side_effect=fakecmd),patch.object(d,'pin_programs',return_value=(Path('/sys/fs/bpf/test'),{})),patch.object(d,'verify',side_effect=fakeverify),patch.object(d.os,'chown'),patch.object(broker,'run_unit',side_effect=rununit),patch.object(broker,'wait'),patch.object(d,'state',return_value={'ActiveState':'active'}):
                self.assertIn('192.0.2.42',broker.start('us',good()))
            self.assertEqual(events,['dns','verify','relay-host','relay-netns','proxy-test','browser'])

    def test_start_never_authorizes_failed_bpf(self):
        broker=object.__new__(d.Broker);broker.uid=1000;broker.gid=1000;broker.home='/home/testuser';broker.user='testuser';broker.project=Path('/srv/test/castom_firefox')
        with tempfile.TemporaryDirectory() as td,patch.object(d,'RUNS',Path(td)),patch.object(d,'PINROOT',Path(td)/'pins'):
            path=Path(td)/'us'
            def fakecmd(tool,*args,**kwargs):
                text='[{"ifname":"lo"}]' if '-j' in args else ('net:[12345]' if '/usr/bin/readlink' in args else '')
                return subprocess.CompletedProcess([],0,text,'')
            def stop(name): self.assertFalse((path/'verified').exists())
            with patch.object(broker,'reap'),patch.object(d,'idle'),patch.object(d,'listener',side_effect=[True,False]),patch.object(d,'ns_exists',return_value=True),patch.object(d,'cmd',side_effect=fakecmd),patch.object(d,'pin_programs',return_value=(Path('/sys/fs/bpf/test'),{})),patch.object(d,'verify',side_effect=ValueError('missing hook')),patch.object(d.os,'chown'),patch.object(broker,'run_unit') as launch,patch.object(broker,'stop_network',side_effect=stop) as cleanup,patch.object(d,'browser_present',return_value=False),patch.object(d,'pids',return_value=[]):
                with self.assertRaisesRegex(ValueError,'missing hook'):broker.start('us',good())
                self.assertEqual(launch.call_count,1)
                cleanup.assert_called_once_with('us')
                self.assertFalse(path.exists())

    def test_map_bytes_and_link(self):
        raw=d.raw_map('127.0.0.1',1096)
        self.assertEqual(raw.hex(),'7f00000104480000')
        info={'name':'endpoint_cfg','type':'array','bytes_key':4,'bytes_value':8,'max_entries':1,'flags':128,'frozen':1,'id':25}
        val={'key':['0x00']*4,'value':[],'formatted':{'key':0,'value':{'addr':16777343,'port':18436,'reserved':0}}}
        def fake(tool,*args,**kwargs):
            if args[1:3]==('map','show'): obj=info
            elif args[1:3]==('map','lookup'): obj=val
            else:
                name=Path(args[-1]).name
                obj={'name':name,'type':'cgroup_sock_addr','tag':d.COMMON_TAG,'id':list(d.HOOKS).index(name)+1}
                if name=='cf_connect4': obj['map_ids']=[25]
            return subprocess.CompletedProcess([],0,json.dumps(obj),'')
        with patch.object(d,'cmd',side_effect=fake):
            self.assertEqual(len(d.pin_programs('us','127.0.0.1',1096,load=False)[1]),4)
            with self.assertRaisesRegex(ValueError,'endpoint mismatch'): d.pin_programs('us','127.0.0.1',1099,load=False)
            info['frozen']=0
            with self.assertRaisesRegex(ValueError,'not frozen'): d.pin_programs('us','127.0.0.1',1096,load=False)

    def test_gateway_protocols(self):
        for kind in ('SOCKS5','HTTP','HTTPS'):
            cfg=d.gateway_config(ep(kind=kind,host='proxy.example.com',ip='192.0.2.12',port=443,credentials={'user':'u','password':'secret'}),1102)
            out=cfg['outbounds'][0]
            self.assertEqual(len(cfg['outbounds']),1)
            self.assertEqual(out['server'],'192.0.2.12')
            self.assertEqual(out['password'],'secret')
            self.assertEqual(cfg['dns']['servers'][0]['detour'],'upstream')
            if kind=='HTTPS': self.assertEqual(out['tls'],{'enabled':True,'server_name':'proxy.example.com','insecure':False})
            else: self.assertNotIn('tls',out)
        for invalid in [ep(host='127.0.0.2'),ep(ip='0.0.0.0'),ep(ip='224.1.1.1'),ep(host='x;id'),ep(credentials={'user':'a:b','password':'p'})]:
            with self.assertRaises(ValueError):d.endpoint(invalid)

    def test_remote_start_no_secret_in_unit_arguments(self):
        broker=object.__new__(d.Broker)
        broker.uid=1000;broker.gid=1000;broker.home='/home/testuser';broker.user='testuser';broker.project=Path('/srv/test/castom_firefox')
        remote=ep(kind='HTTPS',host='proxy.example.com',ip='192.0.2.12',port=443,credentials={'user':'dummy-user','password':'dummy-secret'})
        with tempfile.TemporaryDirectory() as td,patch.object(d,'RUNS',Path(td)),patch.object(d,'PINROOT',Path(td)/'pins'):
            path=Path(td)/'us'
            def rununit(name,part,props,args,**kw):
                self.assertNotIn('dummy-secret',str((props,args,kw)))
                if part=='dns':
                    self.assertIn('IPAddressAllow=127.0.0.1/32 192.0.2.12/32',props)
                    cfg=json.loads((path/'gateway.json').read_text())
                    self.assertEqual(cfg['outbounds'][0]['password'],'dummy-secret')
                    self.assertEqual(cfg['outbounds'][0]['tls']['server_name'],'proxy.example.com')
            def fakecmd(tool,*args,**kwargs):
                text='[{"ifname":"lo"}]' if '-j' in args else ('net:[12345]' if '/usr/bin/readlink' in args else ('192.0.2.42' if '/usr/bin/curl' in args else ''))
                return subprocess.CompletedProcess([],0,text,'')
            with patch.object(broker,'reap'),patch.object(d,'idle'),patch.object(d,'listener',return_value=False) as listener,patch.object(d,'ns_exists',return_value=True),patch.object(d,'cmd',side_effect=fakecmd),patch.object(d,'pin_programs',return_value=(Path('/sys/fs/bpf/test'),{})) as pin,patch.object(d,'verify',return_value='six filters'),patch.object(d.os,'chown'),patch.object(broker,'run_unit',side_effect=rununit),patch.object(broker,'wait'),patch.object(d,'state',return_value={'ActiveState':'active'}):
                broker.start('us',good(endpoint=remote))
                listener.assert_called_once_with(1102)
                pin.assert_called_once_with('us','192.0.2.12',443)
                self.assertFalse((path/'gateway.json').exists())
                self.assertNotIn('dummy-secret',(path/'session.json').read_text())

if __name__=='__main__':unittest.main()
