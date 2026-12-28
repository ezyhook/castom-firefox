"""Trusted TUN policy and readiness; portable, no privileged side effects."""
import contextlib
import hashlib
import io
import json
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tests.runtime.test_mount_aliases import D
import runtime_stage
from experiments.tun import policy


class TrustedTun(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.runs = Path(self.temp.name)
        self.run = self.runs/'demo'
        self.run.mkdir(mode=0o755)
        self.dns = D._dns.PRESETS['Cloudflare']
        self.token = 'a'*24
        marker = self.run/'unit-generation'
        marker.write_text(self.token+'\n')
        marker.chmod(0o600)
        self.patcher = patch.object(D,'RUNS',self.runs)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.service = 'castom-firefox4-tun-demo-'+self.token+'.service'
        self.account = 'cf-tun-'+self.token

    def test_config_parity_with_live_prototype(self):
        presets = list(D._dns.PRESETS.values()) + [
            dict(self.dns,port=8443,path='/custom/dns')]
        for dns in presets:
            for mode in ('dual','ipv4'):
                with self.subTest(dns=dns,mode=mode):
                    self.assertEqual(D.tun_config(dns,mode),policy.config(dns,mode))
        for dns,mode in [(dict(self.dns,ip='127.0.0.1'),'dual'),
                         (self.dns,'auto'), (dict(self.dns,path='//evil'),'dual')]:
            with self.assertRaises(ValueError):
                D.tun_config(dns,mode)

    def test_exact_generation_and_worker_properties(self):
        self.assertEqual(D.tun_identity('demo'),(self.service,self.account))
        with patch.object(D,'deny_paths',return_value='/home/demo /mnt/home /run/user') as mask:
            props,argv = D.tun_properties('demo','/home/demo','/mnt/home/project','snapshot')
            mask.assert_called_once_with('/home/demo','/mnt/home/project','snapshot')
        props = dict(s.split('=',1) for s in props)
        expected = {
            'DynamicUser':'yes','User':self.account,'Group':self.account,
            'NoNewPrivileges':'yes','CapabilityBoundingSet':'CAP_NET_ADMIN',
            'AmbientCapabilities':'CAP_NET_ADMIN','RestrictNamespaces':'yes',
            'PrivatePIDs':'yes','PrivateMounts':'yes','PrivateDevices':'yes',
            'ProtectHome':'yes','ProtectSystem':'strict','ProtectProc':'invisible',
            'RestrictAddressFamilies':'AF_INET AF_INET6 AF_NETLINK',
            'BindPaths':'/dev/net/tun','DevicePolicy':'closed',
            'DeviceAllow':'/dev/net/tun rw','IPAddressDeny':'any',
            'IPAddressAllow':'127.0.0.1/32',
            'NetworkNamespacePath':'/run/netns/castom-firefox4-demo',
            'InaccessiblePaths':'/home/demo /mnt/home /run/user /run/castom-firefoxd /run/netns',
            'LoadCredential':'tun.json:'+str(self.run/'tun.json'),
        }
        for key,value in expected.items():
            self.assertEqual(props[key],value,key)
        relay = 'castom-firefox4-relay-netns-demo-'+self.token+'.service'
        for key in ('BindsTo','After'):
            self.assertEqual(props[key],'castom-firefoxd.service '+relay)
        self.assertEqual(argv,[str(D.BIN),'run','-c','/run/credentials/'+self.service+'/tun.json'])
        self.assertNotIn('RuntimeMaxSec',props)
        with patch.object(D,'unit_token',side_effect=[self.token,'b'*24]):
            with self.assertRaisesRegex(ValueError,'generation changed'):
                D.tun_properties('demo','/home/demo','/mnt/home/project','snapshot')
        for module, lookup in ((D.pwd,'getpwnam'),(D.grp,'getgrnam')):
            with patch.object(module,lookup,return_value=object()):
                with self.assertRaisesRegex(ValueError,'account already exists'):
                    D.tun_properties('demo','/home/demo','/mnt/home/project','snapshot')
        (self.run/'unit-generation').unlink()
        with self.assertRaisesRegex(ValueError,'protected unit generation'):
            D.tun_identity('demo')

    def test_config_staging_is_exclusive_and_data_only(self):
        digest = D.stage_tun_config('demo',self.dns,'dual')
        p = self.run/'tun.json'
        data = p.read_bytes()
        self.assertEqual(digest,hashlib.sha256(data).hexdigest())
        self.assertEqual(json.loads(data),D.tun_config(self.dns,'dual'))
        self.assertEqual(p.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):
            D.stage_tun_config('demo',self.dns,'ipv4')
        self.assertEqual(p.read_bytes(),data)
        p.unlink()
        elsewhere = self.runs/'unrelated'
        elsewhere.write_text('unchanged')
        p.symlink_to(elsewhere)
        with self.assertRaises(OSError):
            D.stage_tun_config('demo',self.dns,'dual')
        self.assertEqual(elsewhere.read_text(),'unchanged')
        p.unlink()
        self.run.chmod(0o777)
        with self.assertRaisesRegex(ValueError,'Unsafe TUN'):
            D.stage_tun_config('demo',self.dns,'dual')
        self.assertFalse(p.exists())

    def test_exact_interfaces_and_routes(self):
        lo = dict(ifname='lo',flags=['UP'])
        a4 = dict(local='172.29.150.1',prefixlen=30,family='inet')
        a6 = dict(local='fd45:fe8a:6270::1',prefixlen=126,family='inet6')
        ll = dict(local='fe80::1',prefixlen=64,family='inet6')
        tun = dict(ifname='tun0',flags=['UP'],addr_info=[a4,a6,ll])
        D.check_tun_links([lo,tun],'dual')
        D.check_tun_links([lo,dict(tun,addr_info=[a4,ll])],'ipv4')
        for links,mode in [
            ([lo,tun,dict(ifname='eth0')],'dual'),([lo],'dual'),
            ([dict(lo,flags=[]),tun],'dual'),([lo,dict(tun,flags=[])],'dual'),
            ([lo,dict(tun,addr_info=[a4])],'dual'),([lo,tun],'ipv4'),
            ([lo,dict(tun,addr_info=[a4,a6,ll,dict(a4,local='169.254.1.2')])],'dual'),
        ]:
            with self.assertRaises(ValueError):
                D.check_tun_links(links,mode)
        route=[dict(dst='default',dev='tun0')]
        D.check_tun_routes(route,route,'dual')
        D.check_tun_routes(route,[],'ipv4')
        for r4,r6,mode in [
            ([],route,'dual'),(route,[],'dual'),(route,route,'ipv4'),
            (route*2,route,'dual'),([dict(dst='default',dev='eth0')],route,'dual'),
            ([dict(route[0],gateway='1.2.3.4')],route,'dual'),
            ([dict(route[0],nexthops=[{'dev':'eth0'}])],route,'dual'),
        ]:
            with self.assertRaises(ValueError):
                D.check_tun_routes(r4,r6,mode)

    def test_worker_filter_and_privilege_checks(self):
        lines=['319 cgroup_inet_ingress sd_fw_ingress',
               '318 cgroup_inet_egress sd_fw_egress',
               '317 cgroup_device sd_devices']
        D.tun_filter_check('\n'.join(lines))
        for line in lines:
            with self.assertRaises(ValueError):
                D.tun_filter_check('\n'.join(x for x in lines if x!=line))
        status=dict(Uid='62001 '*4,Gid='62001 '*4,Groups='62001',
                    CapEff='1000',CapPrm='1000',CapBnd='1000',
                    CapInh='1000',CapAmb='1000',NoNewPrivs='1',Seccomp='2',NSpid='123 1')
        D.check_tun_privileges(status,62001,62001,1000,62002)
        for key,value in [('CapEff','1001'),('CapBnd','0'),('CapAmb','2000'),
                          ('CapPrm','0'),('CapInh','2000'),('NoNewPrivs','0'),
                          ('Seccomp','0'),('NSpid','123'),('Groups','0 62001'),
                          ('Uid','62001 0 62001 62001'),('Gid','0 0 0 0')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                D.check_tun_privileges(dict(status,**{key:value}),62001,62001,1000,62002)
        for uid in (0,1000,62002):
            with self.assertRaises(ValueError):
                D.check_tun_privileges(status,uid,62001,1000,62002)

    def test_exact_unit_invocation(self):
        info=dict(Id=self.service,LoadState='loaded',ActiveState='active',MainPID='123',
                  InvocationID='b'*32,ControlGroup='/system.slice/'+self.service,
                  DynamicUser='yes',User=self.account,Group=self.account)
        def output(values):
            return SimpleNamespace(stdout='\n'.join(k+'='+v for k,v in values.items()))
        with patch.object(D,'cmd',return_value=output(info)):
            self.assertEqual(D.tun_unit_snapshot('demo'),info)
        for changes in (dict(Id='other.service'),dict(MainPID='0'),dict(InvocationID='0'*32),
                        dict(DynamicUser='no'),dict(User='root'),dict(Group='root'),
                        dict(ActiveState='inactive'),dict(ControlGroup='/other')):
            with patch.object(D,'cmd',return_value=output(dict(info,**changes))):
                with self.assertRaises(ValueError):
                    D.tun_unit_snapshot('demo')

    def test_readiness_numeric_controls_and_no_privileges(self):
        status='\n'.join(k+': 0000' for k in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'))+'\nNoNewPrivs: 1\n'
        net='net:[789]'
        with patch.object(D.os,'getuid',return_value=1000), \
             patch.object(D.os,'readlink',return_value=net), \
             patch.object(D.Path,'read_text',return_value=status), \
             patch.object(D,'tun_dns_address',return_value='104.26.12.205'), \
             patch.object(D,'cmd',return_value=SimpleNamespace(stdout='8.8.8.8')) as c:
            self.assertEqual(D.tun_readiness_probe(net),dict(socks='8.8.8.8',tun='8.8.8.8'))
            a,b=[call.args for call in c.call_args_list]
            for args in (a,b):
                self.assertEqual(args[0],'curl')
                self.assertIn('api.ipify.org:443:104.26.12.205',args)
                self.assertNotIn('--insecure',args)
            self.assertIn('--socks5',a)
            self.assertNotIn('--socks5-hostname',a)
            self.assertNotIn('--socks5',b)
            self.assertEqual(b[b.index('--proxy')+1],'')
        for bad in (status.replace('NoNewPrivs: 1','NoNewPrivs: 0'),
                    status.replace('CapBnd: 0000','CapBnd: 1000')):
            with patch.object(D.os,'getuid',return_value=1000), \
                 patch.object(D.os,'readlink',return_value=net), \
                 patch.object(D.Path,'read_text',return_value=bad), \
                 patch.object(D,'tun_dns_address') as dns:
                with self.assertRaises(ValueError):
                    D.tun_readiness_probe(net)
                dns.assert_not_called()

    def test_readiness_child_reports_expected_failures_without_traceback(self):
        for error in (TimeoutError('timed out'),OSError('unreachable'),
                      ValueError('invalid reply'),RuntimeError('curl: failed'),
                      subprocess.TimeoutExpired(['curl'],8)):
            with self.subTest(error=type(error).__name__), \
                 patch.object(D,'tun_readiness_probe',side_effect=error), \
                 contextlib.redirect_stdout(io.StringIO()) as out, \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(D.tun_readiness_main('net:[789]'),1)
                self.assertEqual(out.getvalue(),'')
                self.assertIn(type(error).__name__,err.getvalue())
                self.assertNotIn('Traceback',err.getvalue())
        with patch.object(D,'tun_readiness_probe',return_value={'socks':'8.8.8.8','tun':'8.8.8.8'}), \
             contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(D.tun_readiness_main('net:[789]'),0)
            self.assertEqual(json.loads(out.getvalue()),{'socks':'8.8.8.8','tun':'8.8.8.8'})
            self.assertEqual(err.getvalue(),'')

    def test_readiness_child_handles_dns_socket_timeout_before_https(self):
        net='net:[789]'
        status='\n'.join(k+': 0000' for k in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'))+'\nNoNewPrivs: 1\n'
        with patch.object(D.os,'getuid',return_value=1000), \
             patch.object(D.os,'readlink',return_value=net), \
             patch.object(D.Path,'read_text',return_value=status), \
             patch.object(D.socket,'socket') as factory, \
             patch.object(D,'cmd') as command, \
             contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            sock=factory.return_value.__enter__.return_value
            sock.recv.side_effect=TimeoutError('timed out')
            self.assertEqual(D.tun_readiness_main(net),1)
            sock.connect.assert_called_once_with((D.TUN_DNS,53))
            command.assert_not_called()
            self.assertEqual(out.getvalue(),'')
            self.assertIn('TimeoutError: timed out',err.getvalue())
            self.assertNotIn('Traceback',err.getvalue())

    def test_initial_dns_retry_is_bounded_and_only_for_timeout(self):
        with patch.object(D,'tun_dns_address',side_effect=[TimeoutError('first'), '104.26.12.205']) as dns, \
             patch.object(D.time,'monotonic',side_effect=[10.0,11.125]):
            self.assertEqual(D.tun_readiness_dns(initial=True),'104.26.12.205')
            self.assertEqual([c.kwargs for c in dns.call_args_list],[dict(timeout=1.0),dict(timeout=2.875)])
        for initial in (False,True):
            with patch.object(D,'tun_dns_address',return_value='104.26.12.205') as dns:
                self.assertEqual(D.tun_readiness_dns(initial=initial),'104.26.12.205')
                if initial:
                    dns.assert_called_once_with(timeout=1.0)
                else:
                    dns.assert_called_once_with()
        for error in (ValueError('invalid reply'),OSError('unreachable')):
            with patch.object(D,'tun_dns_address',side_effect=error) as dns:
                with self.assertRaises(type(error)):
                    D.tun_readiness_dns(initial=True)
                dns.assert_called_once_with(timeout=1.0)
        with patch.object(D,'tun_dns_address',side_effect=TimeoutError('offline')) as dns, \
             patch.object(D.time,'monotonic',side_effect=[10,14]):
            with self.assertRaises(TimeoutError):
                D.tun_readiness_dns(initial=True)
            dns.assert_called_once_with(timeout=1.0)
        with patch.object(D,'tun_dns_address',side_effect=TimeoutError('offline')) as dns, \
             patch.object(D.time,'monotonic',side_effect=[10,11]):
            with self.assertRaises(TimeoutError):
                D.tun_readiness_dns(initial=True)
            self.assertEqual(dns.call_count,2)

    def test_readiness_child_cli_rejects_invalid_namespace_cleanly(self):
        # Exercise the actual __main__ dispatch in an independent process.
        for name in ('daemon.py','dns_settings.py'):
            shutil.copyfile(runtime_stage.source(name),self.runs/name)
        for flag in ('--tun-readiness','--tun-readiness-initial'):
            result=subprocess.run([sys.executable,'-I','-B',str(self.runs/'daemon.py'),
                                   flag,'not-a-namespace'],
                                  capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,1)
            self.assertEqual(result.stdout,'')
            self.assertIn('Unexpected TUN probe identity',result.stderr)
            self.assertNotIn('Traceback',result.stderr)

    def test_bounded_parent_readiness_and_fatal_mismatch(self):
        net='net:[789]'
        good=SimpleNamespace(stdout=json.dumps(dict(socks='8.8.8.8',tun='8.8.8.8')))
        bad=SimpleNamespace(stdout=json.dumps(dict(socks='8.8.8.8',tun='9.9.9.9')))
        for responses,attempts,expected in [
            ([RuntimeError('not ready'),good],2,None),
            ([bad],1,'differs from SOCKS'),
            ([RuntimeError('offline')]*4,4,'readiness failed'),
        ]:
            with patch.object(D.os,'readlink',return_value='net:[1]'), \
                 patch.object(D,'cmd',side_effect=responses) as c, \
                 patch.object(D.time,'sleep') as sleep:
                verify=Mock()
                args=('demo',1000,1000,net,'8.8.8.8',verify)
                if expected:
                    with self.assertRaisesRegex(ValueError,expected):
                        D.wait_tun_readiness(*args)
                else:
                    self.assertEqual(D.wait_tun_readiness(*args),'8.8.8.8')
                self.assertEqual(c.call_count,attempts)
                self.assertEqual(verify.call_count,attempts+(expected is None))
                self.assertEqual(sleep.call_count,attempts-1)
                argv=c.call_args.args
                self.assertEqual(argv[:5],('ip','netns','exec','castom-firefox4-demo','/usr/bin/setpriv'))
                for flag in ('--reuid=1000','--regid=1000','--clear-groups','--inh-caps=-all',
                             '--ambient-caps=-all','--bounding-set=-all','--no-new-privs','-I','-B'):
                    self.assertIn(flag,argv)
                self.assertEqual([call.args[-3:] for call in c.call_args_list],
                                 [(D.LIB/'daemon.py','--tun-readiness-initial',net)]
                                 +[(D.LIB/'daemon.py','--tun-readiness',net)]*(attempts-1))

    def test_full_process_audit_delegates_mount_alias_proof(self):
        info=dict(MainPID='123',InvocationID='b'*32,ControlGroup='/system.slice/'+self.service)
        proc=Path('/proc/123')
        net='net:[789]'
        namespaces={
            str(proc/'ns/net'):net, '/proc/self/ns/net':'net:[1]',
            str(proc/'ns/pid'):'pid:[789]', '/proc/self/ns/pid':'pid:[1]',
            str(proc/'exe'):str(D.BIN),
        }
        def read_text(path):
            if path==proc/'status':return 'Uid: 62001 62001 62001 62001'
            if path==proc/'cgroup':return '0::'+info['ControlGroup']
            raise AssertionError(path)
        def file_stat(path):
            if path in (proc/'root/dev/net/tun',Path('/dev/net/tun')):
                return SimpleNamespace(st_mode=stat.S_IFCHR,st_rdev=1234)
            return SimpleNamespace(st_dev=1,st_ino=2 if proc in path.parents else 1)
        with patch.object(D,'tun_unit_snapshot',return_value=info), \
             patch.object(D.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=62001,pw_gid=62001)), \
             patch.object(D.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=62001)), \
             patch.object(D.Path,'read_text',read_text), \
             patch.object(D.Path,'stat',file_stat), \
             patch.object(D.os,'readlink',side_effect=lambda p:namespaces[str(p)]), \
             patch.object(D,'check_tun_privileges') as identities, \
             patch.object(D,'tun_filter_check') as filters, \
             patch.object(D,'cmd',return_value=SimpleNamespace(stdout='filters')), \
             patch.object(D,'binary_hash',return_value='c'*64), \
             patch.object(D,'verify_private_paths') as aliases:
            args=('demo',1000,62002,net,'/home/demo','/mnt/home/project',{'original'},'c'*64)
            self.assertEqual(D.verify_tun_process(*args),((123,'b'*32),62001))
            aliases.assert_called_once_with(123,'/home/demo','/mnt/home/project',{'original'})
            identities.assert_called_once()
            filters.assert_called_once_with('filters')
            aliases.side_effect=ValueError('Private alias exposed')
            with self.assertRaisesRegex(ValueError,'Private alias exposed'):
                D.verify_tun_process(*args)
            with self.assertRaisesRegex(ValueError,'invocation changed'):
                D.verify_tun_process(*args,expected_invocation=(123,'d'*32))

    def test_dns_probe_checks_response_id_and_public_address(self):
        dns_sock=Mock()
        dns_sock.__enter__=Mock(return_value=dns_sock)
        dns_sock.__exit__=Mock(return_value=False)
        def reply(address,ident):
            query=dns_sock.sendall.call_args.args[0]
            return struct.pack('!6H',ident,0x8180,1,1,0,0)+query[12:]+(
                b'\xc0\x0c'+struct.pack('!HHIH',1,1,10,4)+address)
        with patch('secrets.randbelow',return_value=123),patch.object(D.socket,'socket',return_value=dns_sock):
            dns_sock.recv.side_effect=lambda n:reply(bytes([104,26,12,205]),123)
            self.assertEqual(D.tun_dns_address(),'104.26.12.205')
            dns_sock.connect.assert_called_with((D.TUN_DNS,53))
            for ip,ident in [(bytes([127,0,0,1]),123),(bytes([104,26,12,205]),456)]:
                dns_sock.recv.side_effect=lambda n:reply(ip,ident)
                with self.assertRaises(ValueError):
                    D.tun_dns_address()

    def test_controller_pin_and_exact_prior_authorization(self):
        setup=runtime_stage.root_setup()
        self.assertEqual(setup.RUNTIME_PINS['daemon.py'],
                         hashlib.sha256(runtime_stage.source('daemon.py').read_bytes()).hexdigest())
        old=dict(setup.RUNTIME_PINS,**{'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2','daemon.py':
            'e26f47213c98e24d1dc41753a458d8574ae9601feb3d8b8aa5fb62200cc3bfb3'})
        self.assertIn(old,setup.cache_repair_pins())
        self.assertEqual(setup.runtime_revision({'sources':old}),'rc4-cache-current')
        previous=dict(setup.RUNTIME_PINS,**{'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973'})
        managed=dict(previous,**{'daemon.py':'d0ac63b771fc9e56118fdbf51f1f14e835db8f08764f30249feb9c745a1d6a55'})
        self.assertIn(managed,setup.cache_repair_pins())
        self.assertEqual(setup.runtime_revision({'sources':managed}),'tun-managed-v1')
        readiness=dict(previous,**{'daemon.py':'8e59b687c177ba32efadc5027775bc7c66d7d8e9c5deb38871e4ec85acc5cb73'})
        self.assertIn(readiness,setup.cache_repair_pins())
        self.assertEqual(setup.runtime_revision({'sources':readiness}),'tun-managed-v1-readiness')
        mount_retry=dict(previous,**{'daemon.py':'29b115776eab7b057d647ee85ee7fb3ef95baf25a31333c0160f10eacd06592a'})
        self.assertIn(mount_retry,setup.cache_repair_pins())
        self.assertEqual(setup.runtime_revision({'sources':mount_retry}),'tun-managed-v1-mount-retry')
        dns_retry=dict(previous,**{'daemon.py':'3555dacd910dbccff9182ece72ca6cfba2ca33b397de559de882a61bf84120e2'})
        self.assertIn(dns_retry,setup.cache_repair_pins())
        self.assertEqual(setup.runtime_revision({'sources':dns_retry}),'tun-managed-v1-dns-retry')
        udp=dict(previous,**{'daemon.py':'f5293c3bb9a5034d69cb6cb2c66da2cd3977ecba84f1d8000b774e5f9be910f2'})
        self.assertEqual(setup.runtime_revision({'sources':udp}),'tun-managed-v1-udp')
        guard=dict(previous,**{'daemon.py':'2ddf34aedf954187fa00fd85ba51284f7201c75ab521ac36bc97d590b4f87259'})
        self.assertEqual(setup.runtime_revision({'sources':guard}),'tun-managed-v1-udp-link-local')
        trial=dict(setup.RUNTIME_PINS,**{'daemon.py':'56119ab758ecdf81a84f0be21eb8a0d3447e86e73c62de768cbb00bb020d3298'})
        self.assertEqual(setup.runtime_revision({'sources':trial}),'tun-managed-v1-udp-trial')
        published=dict(setup.RUNTIME_PINS)
        published['daemon.py']='00e0efc91264f01ee0e0542bca214284709180db15340addec04a34717ebbda2'
        self.assertEqual(setup.runtime_revision({'sources':published}),'tun-managed-v1-lifecycle-audit')
        self.assertEqual(setup.runtime_revision({'sources':setup.RUNTIME_PINS}),'browser-contract-v1-lw-portal')
        with self.assertRaises(ValueError):
            setup.runtime_revision({'sources':previous})
        primitives=dict(old,**{'daemon.py':'7bdb5e67b76dee5c6f939f395615f7498163b63c079859a3c06f0357c50a2be1'})
        self.assertEqual(setup.runtime_revision({'sources':primitives}),'tun-worker-primitives')

    def test_legacy_rpc_and_exact_opt_in_extension(self):
        self.assertIn('tun',D.PARTS)
        request=dict(op='start',name='demo',gateway=1101,wayland='wayland-0',
                     dns=self.dns,ip_mode='dual',endpoint=dict(kind='SOCKS5',
                     host='127.0.0.1',ip='127.0.0.1',port=1096,credentials=None))
        self.assertEqual(D.validate(request),('start','demo'))
        self.assertEqual(D.validate(dict(request,network_mode='tun')),('start','demo'))
        for bad in ('socks',None,'auto',True):
            with self.assertRaises(ValueError):D.validate(dict(request,network_mode=bad))
        with self.assertRaises(ValueError):D.validate(dict(request,op='probe-update',network_mode='tun'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
