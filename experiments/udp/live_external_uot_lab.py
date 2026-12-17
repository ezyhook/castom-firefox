"""Disposable two-hop TUN/UoT lab, with fixed host TCP-only BPF egress."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import shutil
import struct
import subprocess
import sys
import tempfile
import time

import live_uot_lab as lab
import lab_policy as policy
from probe_upstream import public_address, STUN_HOST, STUN_PORT

ROOT = Path(__file__).resolve().parent
FILTER = Path('/var/cache/castom-firefoxd/trusted/controller/filter.o')
HOOKS = {'cf_connect4': ('connect4','cgroup_inet4_connect'),
         'cf_connect6': ('connect6','cgroup_inet6_connect'),
         'cf_sendmsg4': ('sendmsg4','cgroup_udp4_sendmsg'),
         'cf_sendmsg6': ('sendmsg6','cgroup_udp6_sendmsg')}
DENY_TAG = '691ef55febf78432'
ROLES = ('client','gateway')

require, run, output, wait = lab.require, lab.run, lab.output, lab.wait


def socks_get(port, url, *args):
    require(type(port) is int and 1 <= port <= 65535,'Invalid upstream port')
    return output('/usr/bin/curl','-q','--noproxy','','--socks5-hostname',
                  f'127.0.0.1:{port}','--proto','=https','--fail','--silent',
                  '--show-error','--max-time','20','--max-filesize','16384',
                  *args,url,timeout=25)


def dns_name(value):
    # JSON DoH providers can render the same DNS name with or without a
    # final root dot, and DNS ASCII labels compare case-insensitively.
    require(type(value) is str and value.isascii(), 'Invalid DNS name')
    name=(value[:-1] if value.endswith('.') else value).lower()
    require(0 < len(name) <= 253 and all(
        re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
        for label in name.split('.')), 'Invalid DNS name')
    return name


def stun_target(data):
    require(type(data) is dict and type(data.get('Status')) is int
            and data['Status']==0 and data.get('TC') is False,
            'Invalid protected DNS result')
    question=data.get('Question')
    require(type(question) is list and len(question)==1 and type(question[0]) is dict,
            'Unexpected STUN DNS question shape')
    qname=dns_name(question[0].get('name'))
    qtype=question[0].get('type')
    require(qname==STUN_HOST and type(qtype) is int and qtype==1,
            f'Unexpected STUN DNS question: name={qname}, type={qtype if type(qtype) is int else "non-integer"}')
    answers=data.get('Answer')
    require(type(answers) is list and 0<len(answers)<=64,'Missing or excessive STUN DNS answers')
    records={}
    for item in answers:
        require(type(item) is dict and type(item.get('type')) is int,'Malformed DNS answer')
        if item['type'] not in (1,5):
            continue
        owner=dns_name(item.get('name'))
        records.setdefault(owner,[]).append(item)
    # Accept only A records reached from the exact question, along a
    # bounded unambiguous CNAME chain. Never use an unrelated A record,
    # additional-section address, private target, or host resolver.
    owner=qname
    seen=set()
    for _ in range(9):
        require(owner not in seen,'STUN DNS CNAME loop')
        seen.add(owner)
        rr=records.get(owner,[])
        aliases=[dns_name(item.get('data')) for item in rr if item['type']==5]
        addresses=[item.get('data') for item in rr if item['type']==1]
        if aliases:
            require(len(set(aliases))==1 and not addresses,'Ambiguous STUN DNS CNAME')
            owner=aliases[0]
            continue
        require(addresses,'No public IPv4 STUN DNS answer on verified chain')
        validated=[]
        for value in addresses:
            require(type(value) is str,'Malformed STUN DNS address')
            address=public_address(value)
            require(address.version==4,'Expected IPv4 DNS answer')
            validated.append(str(address))
        return validated[0]
    raise ValueError('STUN DNS CNAME chain too long')


def config(role,target):
    require(role in ROLES and public_address(target).version==4,'Invalid lab role or target')
    c=policy.config(role)
    c['route']['rules'][0]['ip_cidr']=[target+'/32']
    c['route']['rules'][0]['port']=STUN_PORT
    return c


def json_one(value):
    data=json.loads(value)
    if type(data) is list:
        require(len(data)==1,'Unexpected BPF list')
        data=data[0]
    require(type(data) is dict,'Unexpected BPF JSON')
    return data


def bpf(*args):
    exe=shutil.which('bpftool',path='/usr/sbin:/usr/bin')
    require(exe is not None,'bpftool missing')
    return output(exe,*args,root=True)


def protected_object():
    for path in (FILTER.parent.parent.parent,FILTER.parent.parent,FILTER.parent,FILTER,
                 FILTER.with_name('filter.sha256')):
        info=output('/usr/bin/stat','-c','%u %a %F',path,root=True).split(' ',2)
        require(info[0]=='0' and not int(info[1],8)&0o022 and
                info[2]==('regular file' if path in (FILTER,FILTER.with_name('filter.sha256')) else 'directory'),
                'Unprotected filter object or parent')
        require(output('/usr/bin/readlink','-e',path,root=True)==str(path),'Filter path contains a symlink')
    digest=output('/usr/bin/sha256sum',FILTER,root=True).split()[0]
    expected=output('/usr/bin/cat',FILTER.with_name('filter.sha256'),root=True)
    require(re.fullmatch(r'[0-9a-f]{64}',digest) and digest==expected,'Installed filter digest mismatch')
    return digest


def hook_ids(pin, port):
    mp=pin/'maps/endpoint_cfg'
    meta=json_one(bpf('-j','map','show','pinned',mp))
    require(meta['name']=='endpoint_cfg' and meta['type']=='array'
            and meta.get('bytes_key',meta.get('key'))==4
            and meta.get('bytes_value',meta.get('value'))==8
            and meta['max_entries']==1 and meta['flags']==128 and meta.get('frozen')==1,
            'Unexpected endpoint map')
    raw=ipaddress.IPv4Address('127.0.0.1').packed+struct.pack('!HH',port,0)
    lookup=json_one(bpf('-j','map','lookup','pinned',mp,'key','hex','00','00','00','00'))
    require(lookup.get('formatted',lookup).get('value')==
            {'addr':int.from_bytes(raw[:4],'little'),'port':int.from_bytes(raw[4:6],'little'),'reserved':0},
            'BPF endpoint map mismatch')
    ids={}
    for prog in HOOKS:
        info=json_one(bpf('-j','prog','show','pinned',pin/'progs'/prog))
        require(info['name']==prog and info['type']=='cgroup_sock_addr','Unexpected BPF program')
        if prog=='cf_connect4':
            require(info.get('map_ids')==[meta['id']],'Wrong endpoint map link')
        else:
            require(info['tag']==DENY_TAG,'Wrong deny program tag')
        ids[prog]=int(info['id'])
    return ids


def verify_hooks(rows, ids):
    parsed=[line.split() for line in rows.splitlines()]
    for prog, (_,hook) in HOOKS.items():
        require(any(len(row)>=3 and row[0]==str(ids[prog]) and row[1]==hook and row[-1]==prog
                    for row in parsed),'Missing host BPF hook: '+prog)
    for hook,prog in (('cgroup_inet_ingress','sd_fw_ingress'),('cgroup_inet_egress','sd_fw_egress')):
        require(any(len(row)>=3 and row[1]==hook and row[-1]==prog for row in parsed),
                'Missing host systemd IP filter')


class ExternalLab(lab.Lab):
    def __init__(self,port):
        super().__init__()
        self.port=port
        self.pin=Path('/sys/fs/bpf')/self.prefix
        self.pin_created=False
        self.ids=None
        self.upstream_sock=self.relay_dir/'upstream.sock'

    def load_filter(self):
        protected_object()
        require(output('/usr/bin/findmnt','-n','-o','FSTYPE','--target','/sys/fs/bpf',root=True)=='bpf',
                'bpffs unavailable')
        run('/usr/bin/mkdir','-m','0700',self.pin,root=True)
        self.pin_created=True
        run('/usr/bin/mkdir','-m','0700',self.pin/'maps',root=True)
        bpf('prog','loadall',FILTER,self.pin/'progs','pinmaps',self.pin/'maps')
        raw=ipaddress.IPv4Address('127.0.0.1').packed+struct.pack('!HH',self.port,0)
        bpf('map','update','pinned',self.pin/'maps/endpoint_cfg','key','hex','00','00','00','00',
            'value','hex',*raw.hex(' ').split())
        bpf('map','freeze','pinned',self.pin/'maps/endpoint_cfg')
        self.ids=hook_ids(self.pin,self.port)

    def verify_host(self, name):
        require(lab.unit_state(name)=='active','Host relay inactive')
        pid=output(lab.SYSTEMCTL,'show','-p','MainPID','--value',name)
        require(pid.isdecimal() and int(pid)>0,'Missing host relay PID')
        proc='/proc/'+pid
        require(output('/usr/bin/readlink',proc+'/ns/net',root=True)==self.host_net,
                'Unexpected host relay namespace')
        info=dict(line.split(':',1) for line in output('/usr/bin/cat',proc+'/status',root=True).splitlines()
                  if ':' in line)
        require(set(map(int,info['Uid'].split()))=={os.getuid()} and info['NoNewPrivs'].strip()=='1'
                and all(int(info[key],16)==0 for key in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb')),
                'Unexpected host relay privileges')
        cg=output(lab.SYSTEMCTL,'show','-p','ControlGroup','--value',name)
        require(cg=='/system.slice/'+name,'Unexpected host relay cgroup')
        require(hook_ids(self.pin,self.port)==self.ids,'BPF identities changed')
        verify_hooks(bpf('cgroup','show','/sys/fs/cgroup'+cg,'effective'),self.ids)
        return pid

    def host_relay(self,label):
        name=self.prefix+'-'+label+'.service'
        require(self.ids is not None and lab.unit_state(name)=='inactive','Host relay not ready to start')
        if self.upstream_sock.exists():
            st=self.upstream_sock.lstat()
            require(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.getuid(),'Unexpected stale socket')
            self.upstream_sock.unlink()
        gate=self.root/(label+'.verified')
        props=['Type=exec',f'User={os.getuid()}',f'Group={os.getgid()}',
               'NoNewPrivileges=yes','CapabilityBoundingSet=','AmbientCapabilities=',
               'KillMode=control-group','RuntimeMaxSec=180s','TimeoutStopSec=5s','UMask=0077',
               'ProtectSystem=strict','ProtectHome=yes','PrivateTmp=yes','PrivateDevices=yes',
               'ProtectControlGroups=yes','ProtectKernelTunables=yes','ProtectKernelModules=yes',
               'ProtectKernelLogs=yes','RestrictNamespaces=yes','LimitCORE=0',
               'InaccessiblePaths=-/mnt/home /run/castom-firefoxd /run/user',
               'ReadWritePaths='+str(self.relay_dir),'IPAddressDeny=any','IPAddressAllow=127.0.0.1/32',
               'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK',
               'LoadCredential=guard.py:'+str(ROOT/'host_relay_guard.py')]
        props += ['BPFProgram='+hook+':'+str(self.pin/'progs'/prog) for prog,(hook,_) in HOOKS.items()]
        self.units.append(name)
        run('/usr/bin/systemd-run','--unit='+name,'--collect','--expand-environment=no',
            *['--property='+p for p in props],'--','/usr/bin/python3','-I','-B',
            '/run/credentials/'+name+'/guard.py',gate,self.upstream_sock,self.port,root=True)
        wait(lambda: lab.unit_state(name)=='active')
        identity=self.verify_host(name)
        run('/usr/bin/install','-m','0644','/dev/null',gate,root=True)
        wait(lambda: self.upstream_sock.is_socket() and lab.unit_state(name)=='active',40)
        require(self.verify_host(name)==identity,'Host relay process changed')
        print('PASS: frozen fixed-endpoint BPF, host socket denial checks and host relay verified',flush=True)
        return name

    def gateway_bridge(self):
        name=self.service('gateway','upstream-tcp',
                          ['/usr/bin/socat','TCP4-LISTEN:'+str(policy.OUT_PORT)+
                           ',bind=127.0.0.1,reuseaddr,fork','UNIX-CONNECT:'+str(self.upstream_sock)],relay=True)
        wait(lambda:self.listener('gateway',policy.OUT_PORT))
        return name

    def probe(self, operation,target,expected,attempts=1):
        for i in range(attempts):
            result=run(lab.IP,'netns','exec',self.names['client'],'/usr/bin/setpriv',
                       f'--reuid={os.getuid()}',f'--regid={os.getgid()}','--clear-groups',
                       '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all','--no-new-privs',
                       '/usr/bin/python3','-I','-B',ROOT/'external_packet.py',self.created['client'],
                       operation,target,expected,root=True,check=False,timeout=15)
            if result.returncode==0:
                return
            if result.returncode!=2 or operation!='reply' or i+1==attempts:
                raise ValueError('STUN '+operation+' failed: '+result.stderr.strip())
            print(f'RETRY: external UDP data plane not ready ({i+1}/{attempts})',flush=True)
            time.sleep(1)

    def cleanup(self):
        super().cleanup()
        if self.pin_created:
            for path,key in ((self.pin/'progs',tuple(HOOKS)),(self.pin/'maps',('endpoint_cfg',))):
                for name in key:
                    run('/usr/bin/rm','-f','--',path/name,root=True)
                if run('/usr/bin/test','-d',path,root=True,check=False).returncode==0:
                    run('/usr/bin/rmdir','--',path,root=True)
            run('/usr/bin/rmdir','--',self.pin,root=True)
            require(not self.pin.exists(),'Lab BPF pins remain')
            print('PASS: disposable BPF pins removed',flush=True)


def direct_control(port,expected,target):
    run('/usr/bin/python3','-I','-B',ROOT/'probe_upstream.py','--port',port,
        '--expected-ip',expected,'--stun-ip',target,timeout=35)


def live(project,port,profile):
    require(os.getuid()!=0,'Run as normal desktop user')
    digest=lab.verified_binary(project)
    original=lab.check_original(project,profile)
    print('PASS: existing managed profile active' if original else 'INFO: no profile guard selected',flush=True)
    expected=str(public_address(socks_get(port,'https://api.ipify.org/')))
    dns=socks_get(port,'https://cloudflare-dns.com/dns-query?name='+STUN_HOST+'&type=A',
                  '-H','accept: application/dns-json')
    target=stun_target(json.loads(dns))
    print('PASS: same SOCKS HTTPS exit and protected numeric STUN DNS target established',flush=True)
    direct_control(port,expected,target)
    l=ExternalLab(port)
    print('Disposable external UDP lab:',l.prefix,flush=True)
    subprocess.run([lab.SUDO,'-v'],check=True)
    with tempfile.TemporaryDirectory(prefix='cf-udp-external-') as tmp:
        tmp=Path(tmp)
        for role in ROLES:
            path=tmp/(role+'.json')
            path.write_text(json.dumps(config(role,target)));path.chmod(0o600)
            run(lab.BIN,'check','-c',path)
            l.configs[role]=path
        try:
            run('/usr/bin/mkdir','-m','0755',l.root,root=True)
            l.root_created=True
            run('/usr/bin/install','-d','-m','0700','-o',str(os.getuid()),'-g',str(os.getgid()),
                l.relay_dir,root=True)
            for role in ROLES:
                l.make_namespace(role)
            l.load_filter()
            host=l.host_relay('host')
            l.gateway_bridge()
            l.proxy('gateway')
            wait(lambda:l.listener('gateway',policy.IN_PORT))
            l.bridge('client','gateway','interior')
            tun=l.proxy('client')
            def tun_link():
                require(lab.unit_state(tun)=='active','TUN worker exited')
                links=json.loads(output(lab.IP,'-j','-n',l.names['client'],'addr','show',root=True))
                try:lab.tun_topology.check_links(links,ready=True,mode='dual')
                except ValueError:return False
                return True
            wait(tun_link,20)
            for af in ('-4','-6'):
                run(lab.IP,af,'-n',l.names['client'],'route','add','default','dev',policy.TUN,root=True)
            l.topology('client',tun=True)
            l.topology('gateway')
            print('PASS: isolated client lo+tun0; gateway lo only; no host network links',flush=True)
            l.probe('reply',target,expected,attempts=4)
            l.verify_host(host)
            print('PASS: two real STUN datagrams through TUN and both UoT hops; mapped IP matches SOCKS HTTPS',flush=True)
            l.stop(host)
            l.probe('blocked',target,expected)
            direct_control(port,expected,target)
            l.topology('client',tun=True)
            print('PASS: external UDP blocked when disposable host relay stops; actual upstream remains reachable',flush=True)
            host=l.host_relay('host-retry')
            l.probe('reply',target,expected,attempts=4)
            l.verify_host(host)
            print('PASS: external UDP recovered through reverified BPF host relay',flush=True)
            l.stop(tun)
            l.topology('client')
            l.probe('no-route',target,expected)
            print('PASS: direct IPv4 UDP rejected without TUN',flush=True)
        except BaseException:
            for unit in l.units:
                logs=run('/usr/bin/journalctl','-u',unit,'-n','10','--no-pager','-o','cat',
                         root=True,check=False,timeout=10)
                print('===== '+unit+' =====\n'+logs.stdout.strip(),flush=True)
            raise
        finally:
            l.cleanup()
    require(lab.verified_binary(project)==digest,'Managed sing-box changed during lab')
    if original:
        lab.check_original(project,profile,original)
        print('PASS: original managed TUN session remains active',flush=True)
    print('PASS: same protected binary; no managed profile modified',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',type=Path,required=True)
    parser.add_argument('--port',type=int,required=True)
    parser.add_argument('--profile')
    args=parser.parse_args()
    try:
        live(args.project.resolve(strict=True),args.port,args.profile)
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        if isinstance(exc,subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr.strip()[-1800:],file=sys.stderr)
        raise SystemExit('ERROR: '+str(exc)) from None
