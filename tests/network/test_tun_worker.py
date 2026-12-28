"""Pure checks for disposable dynamic-UID TUN worker; no sudo or systemd."""
from pathlib import Path
import subprocess
import contextlib
from io import StringIO
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'experiments/tun'))
import worker
import live_probe
from dns_settings import PRESETS

NS = 'cf-tun-probe-123456abcdef'
UNIT, USER = worker.names(NS)
UID = 61234
PID = 1234
ID = 'a'*32
CG = '/system.slice/'+UNIT
MASKS = ('/home','/root','/run/user','/mnt/home','/run/castom-firefoxd','/run/netns')
HOST = {'net':'net:[1]', 'pid':'pid:[2]', 'mnt':'mnt:[3]'}
GUEST = {'net':'net:[4]', 'pid':'pid:[5]', 'mnt':'mnt:[6]'}
HASH = 'b'*64
FILTERS = ('10 cgroup_inet_ingress multi sd_fw_ingress\n'
           '11 cgroup_inet_egress multi sd_fw_egress\n'
           '12 cgroup_device multi sd_devices\n')


def unit_info():
    return dict(ActiveState='active', DynamicUser='yes', User=USER, Group=USER,
                ControlGroup=CG, MainPID=str(PID), InvocationID=ID)


def proc_info():
    return dict(Uid=f'{UID} {UID} {UID} {UID}', Gid=f'{UID} {UID} {UID} {UID}',
                Groups=str(UID), CapEff='1000', CapPrm='1000', CapBnd='1000',
                CapInh='1000', CapAmb='1000', NoNewPrivs='1', Seccomp='2',
                NSpid=f'{PID} 1')


class TunWorker(unittest.TestCase):
    def test_exact_unit_and_device_policy(self):
        masks = worker.masks('/home /root /run/user /mnt/home',
                             '/mnt/home/max','/mnt/home/max/project')
        self.assertEqual(masks,MASKS)
        unit,user,props,argv = worker.properties(NS,masks,180)
        self.assertEqual((unit,user),(UNIT,USER))
        for value in ('DynamicUser=yes','User='+USER,'Group='+USER,
                      'NoNewPrivileges=yes','CapabilityBoundingSet=CAP_NET_ADMIN',
                      'AmbientCapabilities=CAP_NET_ADMIN','PrivatePIDs=yes',
                      'PrivateMounts=yes','PrivateDevices=yes','ProtectHome=yes',
                      'BindPaths=/dev/net/tun','DevicePolicy=closed',
                      'DeviceAllow=/dev/net/tun rw','RestrictNamespaces=yes',
                      'IPAddressDeny=any','IPAddressAllow=127.0.0.1/32',
                      'NetworkNamespacePath=/run/netns/'+NS,
                      'LoadCredential=tun.json:/run/'+NS+'/tun.json'):
            self.assertIn(value,props)
        self.assertEqual(argv,[worker.BIN,'run','-c','/run/credentials/'+UNIT+'/tun.json'])
        self.assertEqual([p for p in props if p.startswith('DeviceAllow=')],
                         ['DeviceAllow=/dev/net/tun rw'])
        self.assertEqual([p for p in props if p.startswith('RestrictAddressFamilies=')],
                         ['RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK'])

    def test_mask_and_name_validation(self):
        for bad in ('', '/home /run/user', '/home /run/user -/mnt/home',
                    '/home /run/user /mnt/home /', '/home /run/user /mnt/home //',
                    '/home /run/user /mnt/home /dev',
                    '/home /run/user /mnt/home /mnt/../run',
                    '/home /run/user /mnt/home /tmp/foo\x25n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                worker.masks(bad,'/mnt/home/max','/mnt/home/max/project')
        for ns in ('host','cf-tun-probe-123','cf-tun-probe-123456abcdef/x'):
            with self.assertRaises(ValueError):
                worker.names(ns)
        for seconds in (True,0,59,301):
            with self.assertRaises(ValueError):
                worker.properties(NS,MASKS,seconds)

    def test_dynamic_worker_identity_must_be_distinct(self):
        worker.process_identity(proc_info(),UID,UID,1000,61235)
        for owner,gateway in [(UID,61235),(1000,UID)]:
            with self.assertRaises(ValueError):
                worker.process_identity(proc_info(),UID,UID,owner,gateway)
        for key,value in [('Uid','0 0 0 0'),('Gid','0 0 0 0'),('Groups','0'),
                          ('CapEff','3000'),('CapBnd','3000'),('CapPrm','0'),
                          ('CapInh','2000'),('CapAmb','2000'),
                          ('NoNewPrivs','0'),('Seccomp','0'),
                          ('NSpid',str(PID))]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                worker.process_identity(dict(proc_info(),**{key:value}),UID,UID,1000,61235)

    def test_unit_invocation_identity(self):
        self.assertEqual(worker.unit_identity(unit_info(),UNIT,USER),(PID,ID))
        for key,value in [('MainPID','0'),('InvocationID','0'*32),('User','root'),
                          ('Group','root'),('ControlGroup','/system.slice/other.service'),
                          ('ActiveState','failed'),('DynamicUser','no')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                worker.unit_identity(dict(unit_info(),**{key:value}),UNIT,USER)
        with self.assertRaises(ValueError):
            worker.parse_records('a=1\na=2','=')

    def test_each_bpf_filter_is_required(self):
        worker.check_filters(FILTERS)
        rows=FILTERS.splitlines()
        for row in rows:
            with self.assertRaises(ValueError):
                worker.check_filters('\n'.join(r for r in rows if r!=row))
        with self.assertRaises(ValueError):
            worker.check_filters(FILTERS.replace('sd_fw_egress','unrelated'))

    def test_stat_errors_do_not_become_hidden_path_proof(self):
        for rc,stdout,stderr,missing,wanted in [
            (0,'12:34\n','',False,'12:34'),
            (1,'','No such file or directory',True,None),
            (1,'','Not a directory',True,None),
        ]:
            with patch.object(live_probe,'cmd',return_value=subprocess.CompletedProcess([],rc,stdout,stderr)):
                self.assertEqual(worker.stat_identity(live_probe.cmd,'/fixture',missing=missing),wanted)
        for error,missing in [('Permission denied',True),('No such file or directory',False)]:
            with patch.object(live_probe,'cmd',return_value=subprocess.CompletedProcess([],1,'',error)):
                with self.assertRaises(ValueError):
                    worker.stat_identity(live_probe.cmd,'/fixture',missing=missing)

    def fixture(self, *, change=None):
        proc='/proc/'+str(PID)
        change=change or {}
        checks={
            ('/usr/bin/getent','passwd',USER):f'{USER}:x:{UID}:{UID}::/:/usr/sbin/nologin',
            ('/usr/bin/cat',proc+'/status'):'\n'.join(f'{k}: {v}' for k,v in proc_info().items()),
            ('/usr/bin/cat',proc+'/cgroup'):'0::'+CG,
            ('/usr/bin/readlink',proc+'/exe'):worker.BIN,
            ('/usr/bin/env','PATH=/usr/sbin:/usr/bin:/sbin:/bin','bpftool','cgroup','show','/sys/fs/cgroup'+CG):FILTERS,
            ('/usr/bin/stat','-Lc','%t:%T','/dev/net/tun'):'a:c8',
            ('/usr/bin/stat','-Lc','%t:%T',proc+'/root/dev/net/tun'):'a:c8',
            ('/usr/bin/sha256sum',proc+'/root/run/credentials/'+UNIT+'/tun.json'):HASH+'  config',
        }
        checks.update({('/usr/bin/readlink',proc+'/ns/'+k):v for k,v in GUEST.items()})
        def result(*args,**kw):
            if args[:2]==('/usr/bin/systemctl','show'):
                return '\n'.join(f'{k}={v}' for k,v in unit_info().items())
            return change.get(args,checks[args])
        def command(*args,**kw):
            self.assertTrue(kw.get('root'))
            if args[:2]==('/usr/bin/test','-c'):
                return subprocess.CompletedProcess(args,0,'','')
            self.assertEqual(args[:5],('/usr/bin/env','LC_ALL=C','/usr/bin/stat','-Lc','%d:%i'))
            path=args[-1]
            value=change.get(path,'2:2' if path.startswith(proc+'/root/') else '1:1')
            return subprocess.CompletedProcess(args,0,value,'')
        return result,command

    def audit(self, change=None, expected=None):
        result,cmd=self.fixture(change=change)
        return worker.verify(result,cmd,ns=NS,net_id=GUEST['net'],owner=1000,
                             gateway_uid=61235,mask_paths=MASKS,home='/mnt/home/max',
                             project='/mnt/home/max/project',config_hash=HASH,
                             host_namespaces=HOST,expected=expected)

    def test_full_worker_audit_and_failures(self):
        self.assertEqual(self.audit(),((PID,ID),UID))
        self.assertEqual(self.audit(expected=(PID,ID)),((PID,ID),UID))
        with self.assertRaises(ValueError):
            self.audit(expected=(PID,'c'*32))
        proc='/proc/'+str(PID)
        for change in [
            {('/usr/bin/readlink',proc+'/ns/net'):HOST['net']},
            {('/usr/bin/readlink',proc+'/ns/pid'):HOST['pid']},
            {('/usr/bin/readlink',proc+'/ns/mnt'):HOST['mnt']},
            {('/usr/bin/readlink',proc+'/exe'):'/usr/bin/other'},
            {('/usr/bin/cat',proc+'/cgroup'):'0::/wrong'},
            {('/usr/bin/sha256sum',proc+'/root/run/credentials/'+UNIT+'/tun.json'):'c'*64+'  config'},
            {('/usr/bin/stat','-Lc','%t:%T',proc+'/root/dev/net/tun'):'a:1'},
            {proc+'/root/mnt/home':'1:1'},
            {proc+'/root/dev':'1:1'},
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.audit(change=change)


    def gateway_fixture(self, *, token='1'*24, marker_error=None, marker_text=None,
                        change=None, process_change=None, cgroup=None, changed_generation=False):
        profile='demo'
        gateway_uid=61235
        directory=Path('/run/castom-firefoxd/runs')/profile
        marker=directory/'unit-generation'
        unit='castom-firefox4-dns-'+profile+('-'+token if token else '')+'.service'
        cg='/system.slice/'+unit
        info=dict(Id=unit,LoadState='loaded',ActiveState='active',MainPID='4321',
                  InvocationID='2'*32,ControlGroup=cg,DynamicUser='yes',User='cf-gw-demo',
                  PrivatePIDs='yes',ProtectHome='yes',InaccessiblePaths='/home /root /run/user /mnt/home')
        info.update(change or {})
        process=dict(Uid='61235 61235 61235 61235',CapEff='0',CapBnd='0',
                     NoNewPrivs='1',NSpid='4321 1')
        process.update(process_change or {})
        reads=[]
        def result(*args,**kw):
            self.assertTrue(kw.get('root'))
            if args[:2]==('/usr/bin/systemctl','show'):
                self.assertEqual(args[-1],unit)
                return '\n'.join(f'{k}={v}' for k,v in info.items())
            if args[-1]==directory:
                return 'directory:0:755'
            if args[-1]=='/proc/4321/status':
                return '\n'.join(f'{k}: {v}' for k,v in process.items())
            if args[-1]=='/proc/4321/cgroup':
                return '0::'+cg if cgroup is None else cgroup
            raise AssertionError(args)
        def cmd(*args,**kw):
            self.assertTrue(kw.get('root'))
            self.assertEqual(args[-1],marker)
            if args[0]=='/usr/bin/cat':
                reads.append(True)
                if changed_generation and len(reads)>1:
                    return subprocess.CompletedProcess(args,0,'3'*24+'\n','')
                return subprocess.CompletedProcess(args,0,
                    token+'\n' if marker_text is None else marker_text,'')
            if marker_error:
                return subprocess.CompletedProcess(args,1,'',marker_error)
            if token is None:
                return subprocess.CompletedProcess(args,1,'','No such file or directory')
            return subprocess.CompletedProcess(args,0,'regular file:0:600:1:25\n','')
        return worker.gateway_mask_plan(result,cmd,profile,gateway_uid)

    def test_gateway_generation_selects_exact_token_owned_or_legacy_unit(self):
        for token in ('1'*24,None):
            self.assertEqual(self.gateway_fixture(token=token),'/home /root /run/user /mnt/home')

    def test_gateway_generation_and_identity_fail_closed(self):
        for kwargs in (
            dict(marker_text='not-a-token\n'),
            dict(marker_error='Permission denied'),
            dict(changed_generation=True),
            dict(change={'Id':'castom-firefox4-dns-demo.service'}),
            dict(change={'LoadState':'not-found'}),
            dict(change={'ActiveState':'inactive'}),
            dict(change={'PrivatePIDs':'no'}),
            dict(change={'ProtectHome':'no'}),
            dict(change={'InaccessiblePaths':''}),
            dict(process_change={'Uid':'1000 1000 1000 1000'}),
            dict(process_change={'CapBnd':'1000'}),
            dict(cgroup='0::/wrong'),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.gateway_fixture(**kwargs)


    def test_failed_worker_launch_cleans_only_owned_root_config(self):
        expected_dir=Path('/run')/NS
        for failure in ('mkdir','install','systemd-run'):
            commands=[]
            def command(*args,**kwargs):
                commands.append(args)
                if Path(str(args[0])).name==failure:
                    raise subprocess.CalledProcessError(1,args)
                if args[0]=='/usr/bin/getent':
                    return subprocess.CompletedProcess(args,2,'','')
                return subprocess.CompletedProcess(args,0,'','')
            def result(*args,**kwargs):
                if args[:4]==(live_probe.IP,'netns','exec',NS):
                    return 'net:[424242]'
                if args[:4]==(live_probe.IP,'-j','-n',NS):
                    return '[{"ifname":"lo"}]'
                if args[:3]==(live_probe.IP,'netns','pids'):
                    return ''
                if args[:2]==(live_probe.SYSTEMCTL,'show'):
                    return '/home /root /run/user /mnt/home'
                if args[:3]==('/usr/bin/stat','-Lc','%u:%a'):
                    return '0:700' if args[-1]==expected_dir else '0:600'
                if args[0]=='/usr/bin/sha256sum':
                    return HASH+'  config'
                raise AssertionError(args)
            with self.subTest(failure=failure), contextlib.redirect_stdout(StringIO()), \
                 patch.object(live_probe,'cmd',side_effect=command), \
                 patch.object(live_probe,'result',side_effect=result), \
                 patch.object(live_probe,'verify_session',return_value=(
                    dict(dns=PRESETS['Cloudflare'],ip_mode='dual',gateway_uid=61235),Path('/fixture.sock'))), \
                 patch.object(live_probe,'unit_state',return_value='inactive'), \
                 patch.object(live_probe,'start_relay'), patch.object(live_probe,'worker_journal'), \
                 patch.object(live_probe,'probe',return_value='8.8.8.8'), \
                 patch.object(live_probe.secrets,'token_hex',return_value='123456abcdef'), \
                 patch.object(live_probe.subprocess,'run'), \
                 patch.object(live_probe.pwd,'getpwuid',return_value=SimpleNamespace(pw_dir='/tmp')), \
                 patch.object(live_probe.os,'getuid',return_value=1000), \
                 patch.object(worker,'gateway_mask_plan',return_value='/home /root /run/user /mnt/home'), \
                 patch.object(worker,'masks',return_value=MASKS), patch.object(worker,'digest',return_value=HASH):
                with self.assertRaises(subprocess.CalledProcessError):
                    live_probe.live(Path('/tmp/project'),'demo',hardened_worker=True)
            self.assertIn((live_probe.IP,'netns','delete',NS),commands)
            self.assertIn((live_probe.SYSTEMCTL,'stop',UNIT),commands)
            cleanup=('/usr/bin/rm','-f','--',expected_dir/'tun.json')
            remove_dir=('/usr/bin/rmdir','--',expected_dir)
            if failure=='mkdir':
                self.assertNotIn(cleanup,commands)
                self.assertNotIn(remove_dir,commands)
            else:
                self.assertIn(cleanup,commands)
                self.assertIn(remove_dir,commands)
            self.assertFalse(any('castom-firefox4-dns-demo.service' in a
                                 and a[:2]==(live_probe.SYSTEMCTL,'stop') for a in commands))


if __name__ == '__main__':
    unittest.main(verbosity=2)
