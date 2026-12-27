#!/usr/bin/env python3
"""Single-user, local privileged broker. Never import or execute user code as root."""
import json
import errno
import fcntl
import hashlib
import contextlib
import configparser
from collections import namedtuple
import importlib.util
import ipaddress
import os
import pwd
import grp
import re
import shutil
import socket
import stat
import struct
import sys
import subprocess
import time
from pathlib import Path

LIB = Path(__file__).resolve().parent
_spec=importlib.util.spec_from_file_location('cf_dns_settings',LIB/'dns_settings.py')
_dns=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_dns)
RUNTIME = Path('/run/castom-firefoxd')
RUNS = RUNTIME / 'runs'
SOCK = RUNTIME / 'control.sock'
CACHE = Path('/var/cache/castom-firefoxd')
BIN = CACHE / 'trusted/bin/sing-box'
CANDIDATE = CACHE/'sing-box.candidate'
TRUST = CACHE/'trusted/trust.json'
PROOF = RUNTIME / 'update-probe.json'
REAP_INTERVAL = 2.0
AUDIT_INTERVAL = 4.0
REQUEST_TIMEOUT = 3.0


@contextlib.contextmanager
def update_lock():
    # Administrator holds an exclusive lock through service restart and API
    # verification. The bootstrap uses only update.lock, avoiding deadlock.
    fds=[]
    try:
        for name,mode in (('admin.lock',fcntl.LOCK_SH),('update.lock',fcntl.LOCK_EX)):
            fd=os.open(RUNTIME/name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            fds.append(fd)
            info=os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o077 and info.st_nlink==1,'Unsafe update lock')
            fcntl.flock(fd,mode|fcntl.LOCK_NB)
        yield
    finally:
        for fd in reversed(fds):os.close(fd)


def binary_hash(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()


def all_idle():
    require(not any(RUNS.iterdir()), 'Close all managed profiles before testing updates')
    active=cmd('systemctl','list-units','--all','--state=active,activating,deactivating,reloading','--no-legend','--plain','castom-firefox*-*.service').stdout
    require(not active.strip(), 'Profile services still active')
    for line in cmd('ip','netns','list').stdout.splitlines():
        if line.strip() and line.split()[0].startswith('castom-firefox'):
            require(not cmd('ip','netns','pids',line.split()[0]).stdout.strip(), 'Profile namespace still has processes')
CONF = CACHE / 'trusted/controller.json'
NAME = re.compile(r'[a-z][a-z0-9-]{0,19}')
BASE_NETWORK = ('dns', 'relay-host', 'relay-netns')
PARTS = BASE_NETWORK + ('tun', 'browser')
NETWORK_CONTRACT = 1
UDP_CONTRACT = 1
BROWSER_CONTRACT = 1
# This root-owned allowlist is intentionally independent of the client module.
# Never import or execute a user-owned browser model with root privileges.
BROWSER_TYPES = {
    'firefox': ('Firefox', 'org.mozilla.firefox',
                ('lib/firefox/firefox', 'lib/firefox/firefox-bin')),
    'librewolf': ('LibreWolf', 'io.gitlab.librewolf-community',
                  ('lib/librewolf/librewolf', 'lib/librewolf/librewolf-bin')),
}


def browser_type(value):
    require(type(value) is str and value in BROWSER_TYPES, 'Invalid browser type')
    return BROWSER_TYPES[value]

# UDP is numeric public IPv4 only. DNS is handled by the protected DoH
# route; multicast, local, benchmark and special-purpose ranges are denied.
UDP_DENIED_CIDRS = [
    '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8',
    '169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24',
    '192.88.99.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24',
    '203.0.113.0/24','224.0.0.0/4','240.0.0.0/4',
]


def udp_policy(transport, network, protocol):
    require(type(transport) is str and transport in ('off','uot-v2'),
            'Invalid UDP mode')
    require(transport=='off' or (network=='tun' and protocol=='SOCKS5'),
            'UDP requires explicit TUN and SOCKS5 UoT v2')
    return transport


def udp_rules(inbound, outbound):
    base={'inbound':inbound,'network':'udp'}
    return [
        dict(base,port=[53,853,5353,5355],action='reject'),
        dict(base,ip_version=6,action='reject'),
        dict(base,ip_cidr=list(UDP_DENIED_CIDRS),action='reject'),
        dict(base,ip_cidr=['0.0.0.0/0'],action='route',outbound=outbound),
        dict(base,action='reject'),
    ]


def enable_uot(out):
    require(out.get('type')=='socks' and out.get('version')=='5',
            'UoT requires SOCKS5')
    out.pop('network',None)
    out['udp_over_tcp']={'enabled':True,'version':2}

HOOKS = {'cf_connect4': 'cgroup_inet4_connect', 'cf_connect6': 'cgroup_inet6_connect',
         'cf_sendmsg4': 'cgroup_udp4_sendmsg', 'cf_sendmsg6': 'cgroup_udp6_sendmsg'}
PINROOT = Path('/sys/fs/bpf/castom_firefoxd')
COMMON_TAG = '691ef55febf78432'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


def require(ok, text):
    if not ok:
        raise ValueError(text)


def safe_name(name):
    require(isinstance(name, str) and NAME.fullmatch(name) and name != 'test', 'Invalid profile name')
    return name


def endpoint(value):
    require(type(value) is dict and set(value)=={'kind','host','ip','port','credentials'}, 'Invalid endpoint')
    kind,host,ip,port,secret=(value[k] for k in ('kind','host','ip','port','credentials'))
    require(kind in ('SOCKS5','HTTP','HTTPS'), 'Invalid proxy protocol')
    require(isinstance(ip,str) and len(ip)<=15, 'IPv4 endpoint required')
    addr=ipaddress.IPv4Address(ip)
    require(str(addr)==ip and not (addr.is_unspecified or addr.is_multicast or addr.is_reserved or addr.is_link_local or addr in ipaddress.IPv4Network('0.0.0.0/8') or addr==ipaddress.IPv4Address('255.255.255.255')), 'Invalid upstream IPv4')
    require(isinstance(host,str) and 0<len(host)<=253, 'Invalid proxy hostname')
    try:
        literal=ipaddress.IPv4Address(host)
    except ValueError:
        require('.' in host and not re.fullmatch(r'[0-9.]+',host) and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x) for x in host.split('.')), 'Invalid proxy hostname')
    else:
        require(literal==addr,'Numeric proxy address mismatch')
    require(type(port) is int and 1<=port<=65535, 'Invalid proxy port')
    if secret is not None:
        require(type(secret) is dict and set(secret)=={'user','password'}, 'Invalid credentials')
        for key in ('user','password'):
            v=secret[key]
            require(isinstance(v,str) and 0<len(v)<=(255 if key=='user' else 1024) and all(32<=ord(c)!=127 for c in v), 'Invalid credentials')
            try:
                encoded=v.encode('utf-8')
            except UnicodeError:
                raise ValueError('Invalid credential encoding') from None
            if kind=='SOCKS5': require(len(encoded)<=255,'SOCKS5 credential too long')
        require(':' not in secret['user'],'Invalid username')
    return value


def gateway_config(ep, gateway, dns=None, ip_mode="dual", udp="off"):
    endpoint(ep)
    c=json.loads((LIB/'dns-template.json').read_text())
    c['log']={'disabled':True}
    c['inbounds'][0]['listen_port']=gateway
    out={'type':'socks' if ep['kind']=='SOCKS5' else 'http','tag':'upstream','server':ep['ip'],'server_port':ep['port']}
    if ep['kind']=='SOCKS5': out.update(version='5',network='tcp')
    if ep['kind']=='HTTPS': out['tls']={'enabled':True,'server_name':ep['host'],'insecure':False}
    if ep['credentials'] is not None:
        out.update(username=ep['credentials']['user'],password=ep['credentials']['password'])
    c['outbounds']=[out]
    c=_dns.apply_dns(c,_dns.PRESETS['Cloudflare'] if dns is None else dns,ip_mode)
    if udp_policy(udp,'tun',ep['kind'])!='off':
        enable_uot(out)
        c['route']['rules'][:1]=udp_rules('firefox-in','upstream')
    return c


def validate(req):
    require(type(req) is dict, 'Invalid request')
    op = req.get('op')
    require(op in ('ping', 'start', 'stop', 'status', 'idle', 'journal', 'session', 'probe-update', 'probe-auto'), 'Unknown operation')
    if op == 'ping':
        require(set(req) == {'op'}, 'Unexpected fields')
        return op, None
    if op == 'probe-auto':
        keys = {'op','endpoint'}
        ep = endpoint(req.get('endpoint'))
        if 'udp_mode' in req:
            require(req['udp_mode']=='uot-v2','Invalid automatic UDP trial')
            udp_policy(req['udp_mode'],'tun',ep['kind'])
            keys.add('udp_mode')
        require(set(req) == keys, 'Unexpected automatic probe fields')
        return op, None
    name = safe_name(req.get('name'))
    keys = {'op', 'name'}
    if op in ('start','probe-update'):
        keys |= {'endpoint', 'gateway', 'wayland','dns','ip_mode'}
        if 'browser' in req:
            require(op=='start', 'Browser selection is not allowed in an update probe')
            browser_type(req['browser'])
            keys.add('browser')
        if 'network_mode' in req:
            require(op=='start' and req['network_mode']=='tun', 'Invalid network mode extension')
            keys.add('network_mode')
        _dns.validate_dns(req.get('dns'))
        require(req.get('ip_mode') in ('dual','ipv4'),'Invalid IP mode')
        ep=endpoint(req.get('endpoint'))
        if 'udp_mode' in req:
            require(op=='start' and req['udp_mode']=='uot-v2','Invalid UDP extension')
            udp_policy(req['udp_mode'],req.get('network_mode','socks'),ep['kind'])
            keys.add('udp_mode')
        require(type(req.get('gateway')) is int and 1101 <= req['gateway'] <= 1199, 'Invalid gateway port')
        require(not (ipaddress.IPv4Address(ep['ip']).is_loopback and ep['port']==req['gateway']), 'Upstream and gateway conflict')
        require(isinstance(req.get('wayland'), str) and re.fullmatch(r'wayland-[0-9]{1,4}', req['wayland']), 'Invalid Wayland display')
    require(set(req) == keys, 'Unexpected fields')
    return op, name


def cmd(tool, *args, timeout=30, check=True):
    executable = shutil.which(tool, path=ENV['PATH'])
    require(executable, 'Missing system binary: ' + tool)
    p = subprocess.run([executable, *map(str, args)], cwd='/', env=ENV,
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f'{tool}: {p.stderr.strip()[-1800:] or p.stdout.strip()[-1800:]}')
    return p


def unit_token(name):
    """Retain the unit generation across broker restarts, not across sessions."""
    marker = RUNS / safe_name(name) / 'unit-generation'
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None  # Pre-generation sessions use their original unit names.
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077
                and info.st_size == 25, 'Invalid protected unit generation')
        raw = handle.read(26)
    require(re.fullmatch(rb'[0-9a-f]{24}\n', raw),
            'Invalid protected unit generation')
    return raw[:24].decode('ascii')


def begin_unit_token(name):
    """Never reuse an old systemd-run unit name, even if it stays loaded."""
    import secrets
    token = secrets.token_hex(12)
    marker = RUNS / safe_name(name) / 'unit-generation'
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write((token + '\n').encode('ascii'))
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        marker.unlink(missing_ok=True)
        raise
    return token


def unit(name, part):
    require(part in PARTS, 'Invalid service component')
    name = safe_name(name)
    token = unit_token(name)
    return f'castom-firefox4-{part}-{name}' + (
        '-' + token if token is not None else '') + '.service'


def reject_orphan_units(name):
    """A missing session marker may never hide a live older unit generation."""
    name = safe_name(name)
    result = cmd('systemctl', 'list-units', '--all', '--no-legend',
                 '--plain', '--no-pager',
                 '--state=active,activating,deactivating,reloading,failed',
                 'castom-firefox4-*-'+name+'*.service', timeout=5).stdout
    selected = re.compile(r'castom-firefox4-(?:dns|relay-host|relay-netns|tun|browser)-'
                          + re.escape(name) + r'(?:-[0-9a-f]{24})?\.service')
    for line in result.splitlines():
        fields = line.strip().split()
        if not fields:
            continue
        service = fields[1] if fields[0] == '●' and len(fields) > 1 else fields[0]
        require(not selected.fullmatch(service),
                'Old profile unit still running or failed: ' + service)


def ns(name):
    return 'castom-firefox4-' + safe_name(name)


def state(name, part):
    p = cmd('systemctl', 'show', unit(name, part), '-p', 'LoadState', '-p', 'ActiveState', '-p', 'MainPID', '-p', 'ControlGroup', check=False, timeout=5)
    data = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
    require('ActiveState' in data and 'MainPID' in data and (p.returncode == 0 or data.get('LoadState') == 'not-found'), 'Cannot inspect unit: ' + unit(name, part))
    return data


def status_states(name):
    """Batch only the initial status read; security and lifecycle reads stay fresh."""
    expected={unit(name,p):p for p in PARTS}
    try:
        result=cmd('systemctl','show','--all','--no-pager',
                   '-p','Id','-p','LoadState','-p','ActiveState','-p','MainPID','-p','ControlGroup',
                   *expected,check=False,timeout=5)
        records={}
        for block in re.split(r'\n[ \t]*\n',result.stdout.strip()):
            data={}
            for line in block.splitlines():
                key,sep,value=line.partition('=')
                if not sep or key in data: raise ValueError('Malformed unit record')
                data[key]=value
            identity=data.get('Id')
            if identity not in expected or identity in records: raise ValueError('Unexpected unit identity')
            if not {'LoadState','ActiveState','MainPID','ControlGroup'} <= data.keys() or not data['MainPID'].isascii() or not data['MainPID'].isdecimal() or not data['ActiveState']:
                raise ValueError('Incomplete unit record')
            if data['LoadState']=='not-found' and (data['ActiveState']!='inactive' or data['MainPID']!='0'):
                raise ValueError('Inconsistent missing unit')
            records[identity]=data
        if set(records)!=set(expected) or result.returncode:
            raise ValueError('Incomplete batch')
        return {part:records[identity]['ActiveState'] for identity,part in expected.items()}
    except (ValueError,OSError,subprocess.SubprocessError):
        return {part:state(name,part)['ActiveState'] for part in PARTS}


def ns_exists(name):
    return ns(name) in {line.split()[0] for line in cmd('ip', 'netns', 'list').stdout.splitlines() if line.strip()}


def namespace_identity(name):
    value=cmd('ip','netns','exec',ns(name),'/usr/bin/readlink','/proc/self/ns/net').stdout.strip()
    require(re.fullmatch(r'net:\[[0-9]+\]',value) and value!=os.readlink('/proc/self/ns/net'),
            'Invalid managed namespace identity')
    return value


def pids(name):
    if not ns_exists(name):
        return []
    return [int(x) for x in cmd('ip', 'netns', 'pids', ns(name)).stdout.split()]


def browser_present(name):
    s = state(name, 'browser')
    if s['ActiveState'] not in ('inactive', 'failed') or s['MainPID'] != '0':
        return True
    # Only the exact current-generation relays and TUN worker are not browser
    # processes. Unknown cgroups continue to block cleanup and editing.
    network_groups = set()
    for part in ('relay-netns','tun'):
        info=state(name,part)
        group=info.get('ControlGroup','')
        if group and group=='/system.slice/'+unit(name,part):
            network_groups.add(group)
    for pid in pids(name):
        try:
            groups = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
        except FileNotFoundError:
            continue
        # All other remaining processes, even if Flatpak moved cgroups, block cleanup/editing.
        if not any(g.split(':',2)[-1]==group or g.split(':',2)[-1].startswith(group+'/')
                   for group in network_groups for g in groups):
            return True
    return False


def idle(name):
    for part in PARTS:
        s = state(name, part)
        require(s['ActiveState'] == 'inactive' and s['MainPID'] == '0', 'Service not confirmed inactive: ' + unit(name, part))
    require(not pids(name), 'Namespace still has processes: ' + ns(name))


def reset_stopped_unit(name, part):
    """Clear a completed failure only after proving the unit has stopped."""
    current = state(name, part)
    require(current['ActiveState'] in ('inactive', 'failed') and current['MainPID'] == '0',
            'Service still running: ' + unit(name, part))
    if current['ActiveState'] == 'failed':
        # A collected transient unit may disappear between the two reads.
        # The fresh state, not reset-failed's exit status, confirms the result.
        cmd('systemctl', 'reset-failed', unit(name, part), check=False)
        current = state(name, part)
    require(current['ActiveState'] == 'inactive' and current['MainPID'] == '0',
            'Service not confirmed inactive: ' + unit(name, part))


def listener(port):
    return bool(cmd('ss', '-H', '-ltn', f'sport = :{port}').stdout.strip())


def check_port_reservations(ip_addr, port, gateway):
    """Reserve both ends for the lifetime of every managed session.

    A stopped listener does not release the session's port reservation:
    its browser or another network unit may still exist.
    """
    loopback = ipaddress.IPv4Address(ip_addr).is_loopback
    for other in RUNS.glob('*/session.json'):
        session = json.loads(other.read_text())
        require(session['gateway'] != gateway,
                'Gateway port reserved by another managed session')
        if loopback:
            require(session['gateway'] != port, 'Upstream points at a managed gateway')
        if ipaddress.IPv4Address(session['upstream_ip']).is_loopback:
            require(session['upstream'] != gateway,
                    'Gateway port reserved as another managed upstream')


def prepare_namespace(name, mode, path):
    """Register ownership before the later fallible topology/relay steps.

    A newly created TUN namespace gets a pending marker before ip netns
    add. If creation or identity inspection is ambiguous, cleanup refuses
    to delete the unverified namespace. An existing retained namespace is
    adopted only after the normal topology and listener checks pass.
    SOCKS retains its prior empty-namespace lifecycle.
    """
    marker = path/'tun-session'
    created = not ns_exists(name)
    if created:
        if mode == 'tun':
            marker.write_text('pending\n')
        cmd('ip', 'netns', 'add', ns(name))
    target = namespace_identity(name)
    if mode == 'tun' and created:
        marker.write_text(target+'\n')
    links = json.loads(cmd('ip', '-n', ns(name), '-j', 'link', 'show').stdout)
    require([link['ifname'] for link in links] == ['lo'], 'Unexpected namespace interfaces')
    cmd('ip', '-n', ns(name), 'link', 'set', 'lo', 'up')
    require(not cmd('ip', 'netns', 'exec', ns(name), '/usr/bin/ss', '-H',
                    '-ltn', 'sport = :1080').stdout.strip(), 'Namespace listener occupied')
    require(namespace_identity(name) == target, 'Namespace changed during preparation')
    if mode == 'tun' and not created:
        marker.write_text(target+'\n')
    return target


def gateway_ready(name, port):
    info=state(name,'dns')
    pid=info['MainPID']
    if not pid.isdecimal() or pid=='0':
        return False
    rows=cmd('ss','-H','-ltnp',f'sport = :{port}').stdout.splitlines()
    return len(rows)==1 and ('pid='+pid+',') in rows[0] and '127.0.0.1:'+str(port) in rows[0]


def external_ip(name, uid, gid, required=False):
    """IP display is optional for normal launches; candidate trials require it."""
    try:
        value=cmd('ip','netns','exec',ns(name),'/usr/bin/setpriv',f'--reuid={uid}',f'--regid={gid}',
                  '--init-groups','--inh-caps=-all','--','/usr/bin/curl','-q','--noproxy','',
                  '--socks5-hostname','127.0.0.1:1080','--connect-timeout','8' if required else '3',
                  '--max-time','20' if required else '5','--fail','--silent','--show-error',
                  'https://api.ipify.org',timeout=25 if required else 8).stdout.strip()
        require(ipaddress.ip_address(value).version==4,'IPv4 egress test failed')
        return value
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        if required:raise
        return None


def process_uid_namespace(proc, owner, expected_namespace):
    fields=dict(line.split(':',1) for line in (proc/'status').read_text().splitlines() if ':' in line)
    uids=list(map(int,fields['Uid'].split()))
    return (len(uids)==4 and set(uids)=={owner}
            and os.readlink(proc/'ns/net')==expected_namespace)


def browser_deployment(proc, project, browser):
    """Match the actual executable to the selected private Flatpak deployment.

    This is an observation of normal-user processes, not executable trust:
    the owner's Flatpak tree is writable by that owner. Never execute it as
    root. Bound metadata reads, refuse symlinks/special files, and use only
    fixed app identities and executable paths for the subsequent stat checks.
    """
    _, app, executables = browser_type(browser)
    fd=os.open(proc/'root/.flatpak-info', os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as handle:
        info=os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size<=65536, 'Invalid Flatpak metadata')
        raw=handle.read(65537)
        require(len(raw)<=65536, 'Oversized Flatpak metadata')
    metadata=configparser.ConfigParser(interpolation=None)
    metadata.read_string(raw.decode('utf-8'))
    require(metadata['Application']['name']==app, 'Unexpected Flatpak application')
    deployed=Path(metadata['Instance']['app-path'])
    prefix=project/'data/flatpak/app'/app/'x86_64/stable'
    require(deployed.name=='files' and deployed.parent.parent==prefix
            and re.fullmatch(r'[0-9a-f]{64}',deployed.parent.name)
            and deployed.resolve()==deployed and deployed.is_dir(),
            'Unexpected Flatpak deployment')
    live=os.stat(proc/'exe')
    require(stat.S_ISREG(live.st_mode), 'Unexpected browser executable')
    for rel in executables:
        path=deployed/rel
        try:
            actual=path.stat()
        except FileNotFoundError:
            continue
        if (path.resolve()==path and stat.S_ISREG(actual.st_mode)
                and (actual.st_dev,actual.st_ino)==(live.st_dev,live.st_ino)):
            return True
    return False


def browser_process(name, owner, expected_namespace, project, browser):
    """Observe the selected browser under the owner in the exact NetNS."""
    browser_type(browser)
    for pid in pids(name):
        # Holding a proc directory fd prevents a reused PID from silently
        # switching the set of /proc files that are being inspected.
        try:
            fd=os.open(Path('/proc')/str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:
                proc=Path('/proc/self/fd')/str(fd)
                if (process_uid_namespace(proc,owner,expected_namespace)
                        and browser_deployment(proc,project,browser)
                        and process_uid_namespace(proc,owner,expected_namespace)):
                    return pid
            finally:
                os.close(fd)
        except (OSError, KeyError, ValueError, configparser.Error):
            continue
    return None


def wait_browser(name, owner, expected_namespace, project, browser, generation, seconds=20):
    title=browser_type(browser)[0]
    require(generation is not None, 'Missing browser launch generation')
    deadline=time.monotonic()+seconds
    while True:
        require(unit_token(name)==generation, 'Browser launch generation changed')
        current=state(name,'browser')
        if current['ActiveState'] not in ('active','activating'):
            result=cmd('systemctl','show',unit(name,'browser'),'-p','Result','-p','ExecMainStatus',
                       check=False,timeout=5).stdout
            details=dict(line.split('=',1) for line in result.splitlines() if '=' in line)
            raise ValueError(f'{title} launcher exited before {title} started '
                             f'(state={current["ActiveState"]}, result={details.get("Result","unknown")}, '
                             f'status={details.get("ExecMainStatus","unknown")}). Open the profile journal.')
        if current['ActiveState']=='active':
            pid=browser_process(name,owner,expected_namespace,project,browser)
            if pid is not None:
                require(unit_token(name)==generation and namespace_identity(name)==expected_namespace
                        and state(name,'browser')['ActiveState']=='active',
                        'Browser session changed during startup proof')
                return pid
        if time.monotonic()>=deadline:
            raise ValueError(f'{title} process did not appear within the startup timeout. Open the profile journal.')
        time.sleep(.15)


def stop_started_browser(name):
    """Stop only a generation whose previously absent browser launch was issued."""
    current=state(name,'browser')
    if current.get('LoadState')!='not-found':cmd('systemctl','stop',unit(name,'browser'),timeout=40)
    current=state(name,'browser')
    require(current['ActiveState'] in ('inactive','failed') and current['MainPID']=='0',
            'Failed browser launcher is still running; network was stopped')


def raw_map(ip,port):
    return socket.inet_aton(ip)+struct.pack('!HH',port,0)


def one_json(result):
    obj=json.loads(result.stdout)
    if isinstance(obj,list):
        require(len(obj)==1,'Unexpected BPF result')
        obj=obj[0]
    require(type(obj) is dict,'Unexpected BPF result')
    return obj


def pin_for(name):
    return PINROOT / safe_name(name)


def cleanup_pins(name):
    pin=pin_for(name)
    if pin.exists():
        for sub,files in [('progs',HOOKS),('maps',('endpoint_cfg',))]:
            for f in files:
                (pin/sub/f).unlink(missing_ok=True)
            if (pin/sub).exists(): (pin/sub).rmdir()
        pin.rmdir()


def pin_programs(name,ip,port,load=True):
    pin=pin_for(name)
    mp=pin/'maps/endpoint_cfg'
    progs=pin/'progs'
    raw=raw_map(ip,port)
    if load:
        require(not pin.exists(),'Stale BPF pins; inspect daemon')
        pin.mkdir(mode=0o700)
        (pin/'maps').mkdir(mode=0o700)
        cmd('bpftool','prog','loadall',LIB/'filter.o',progs,'pinmaps',pin/'maps')
        cmd('bpftool','map','update','pinned',mp,'key','hex','00','00','00','00','value','hex',*raw.hex(' ').split())
        cmd('bpftool','map','freeze','pinned',mp)
    meta=one_json(cmd('bpftool','-j','map','show','pinned',mp))
    require(meta['name']=='endpoint_cfg' and meta['type']=='array' and meta.get('bytes_key',meta.get('key'))==4,'Unexpected map shape')
    require(meta.get('bytes_value',meta.get('value'))==8 and meta['max_entries']==1 and meta['flags']==128,'Unexpected map flags/shape')
    require(meta.get('frozen')==1,'Map is not frozen')
    lookup=one_json(cmd('bpftool','-j','map','lookup','pinned',mp,'key','hex','00','00','00','00'))
    val=lookup.get('formatted',lookup).get('value')
    require(val=={'addr':int.from_bytes(raw[:4],'little'),'port':int.from_bytes(raw[4:6],'little'),'reserved':0},'BPF map endpoint mismatch')
    ids={}
    for prog in HOOKS:
        info=one_json(cmd('bpftool','-j','prog','show','pinned',progs/prog))
        require(info['name']==prog and info['type']=='cgroup_sock_addr','BPF identity mismatch')
        if prog=='cf_connect4':
            require(info.get('map_ids')==[meta['id']],'BPF map not linked to connect4')
        else:
            require(info['tag']==COMMON_TAG,'BPF deny program mismatch')
        ids[prog]=int(info['id'])
    return progs,ids


def verify(name, ids):
    cg = state(name, 'dns').get('ControlGroup', '')
    require(cg.startswith('/system.slice/') and cg.endswith('/' + unit(name, 'dns')), 'Unexpected gateway cgroup')
    output = cmd('bpftool', 'cgroup', 'show', '/sys/fs/cgroup' + cg, 'effective').stdout
    rows = [line.split() for line in output.splitlines() if line.split()]
    for prog, hook in HOOKS.items():
        require(any(len(row) >= 3 and row[0] == str(ids[prog]) and row[1] == hook and row[-1] == prog for row in rows), 'Missing BPF hook: ' + prog)
    for hook, prog in [('cgroup_inet_ingress', 'sd_fw_ingress'), ('cgroup_inet_egress', 'sd_fw_egress')]:
        require(any(len(row) >= 3 and row[1] == hook and row[-1] == prog for row in rows), 'Missing systemd IP filter: ' + hook)
    return output


# Mount coordinates identify bind aliases even when realpath cannot. Keep
# this logic inside the independently pinned privileged controller.
Mount = namedtuple('Mount', 'id parent device root point fs source')


def mount_table(text=None):
    if text is None:
        text = Path('/proc/self/mountinfo').read_text()
    def decode(value):
        return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)
    def absolute(value):
        p = Path(decode(value))
        require(p.is_absolute() and '..' not in p.parts, 'Invalid mount coordinate: ' + repr(value))
        return p
    def mount_root(value, fs):
        # Linux nsfs show_path emits opaque namespace inode identities, not
        # directory coordinates. Preserve the identity and mount ID; accept
        # non-path roots only for recognized nsfs handles.
        if fs == 'nsfs' and re.fullmatch(
                r'(?:cgroup|ipc|mnt|net|pid|pid_for_children|time|time_for_children|user|uts):\[[0-9]+\]',
                value):
            return Path(value)
        return absolute(value)
    result = []
    for line in text.splitlines():
        fields = line.split()
        require('-' in fields, 'Invalid mountinfo separator')
        sep = fields.index('-')
        require(sep >= 6 and len(fields) == sep + 4 and
                re.fullmatch(r'[0-9]+:[0-9]+', fields[2]), 'Invalid mountinfo record')
        result.append(Mount(int(fields[0]), int(fields[1]), fields[2],
                            mount_root(fields[3], fields[sep+1]), absolute(fields[4]),
                            fields[sep+1], decode(fields[sep+2])))
    require(any(m.point == Path('/') for m in result) and
            len({m.id for m in result}) == len(result), 'Incomplete mount table')
    return tuple(result)


def below(path, parent):
    return path == parent or parent in path.parents


def same_filesystem(a, b):
    if a.fs != b.fs:
        return False
    # Namespace handles have no directory tree. Only the same opaque
    # inode identity can alias another handle on that filesystem.
    if a.fs == 'nsfs' and (not a.root.is_absolute() or not b.root.is_absolute()):
        return a.device == b.device and a.root == b.root
    if a.device == b.device:
        return True
    # Btrfs subvolumes can have distinct anonymous device numbers on a
    # single block device. Compare the reported block source as well.
    return (a.fs == 'btrfs' and a.source.startswith('/dev/') and
            a.source == b.source)


def private_regions(roots, mounts):
    regions = set()
    for root in roots:
        require(any(below(root, m.point) for m in mounts), 'Unmapped private path')
        for m in mounts:
            if below(root, m.point):
                # Include underlying ancestors too: another bind mount can
                # expose data hidden by a more specific mount in this view.
                regions.add((m, m.root / root.relative_to(m.point)))
            elif below(m.point, root):
                regions.add((m, m.root))
    return regions


def alias_candidates(regions, mounts):
    result = {}
    for origin, coordinate in regions:
        for m in mounts:
            if not same_filesystem(origin, m):
                continue
            if below(coordinate, m.root):
                alias = m.point / coordinate.relative_to(m.root)
            elif below(m.root, coordinate):
                alias = m.point
            else:
                continue
            result.setdefault(alias, set()).add(m.id)
    return result


def required_paths():
    return (LIB, RUNTIME, *(Path(p) for p in
            ('/usr', '/etc', '/proc', '/sys', '/dev', '/run', '/bin', '/sbin', '/lib', '/lib64')))


def protected_roots(home, project):
    roots = {Path(p).resolve(strict=True) for p in (home, project)}
    require(all(p.is_dir() for p in roots), 'Private path is not a directory')
    # Protect aliases of the standard ProtectHome locations too.
    for p in map(Path, ('/home', '/root', '/run/user')):
        if os.path.lexists(p):
            roots.add(p.resolve(strict=True))
    return roots


def mask_plan(roots, mounts):
    regions = private_regions(roots, mounts)
    candidates = set(alias_candidates(regions, mounts)) | set(roots)
    # If a dedicated filesystem has a full-volume mount, mask that volume
    # rather than only the selected account's subtree, as the old rule did.
    system = [m for m in mounts if m.point == Path('/')]
    for m in mounts:
        if (m.point != Path('/') and m.root == Path('/') and
                not any(same_filesystem(m, x) for x in system) and
                any(same_filesystem(m, origin) for origin, _ in regions) and
                not any(below(x, m.point) for x in required_paths())):
            candidates.add(m.point)
    # Validate all candidates, even a descendant of a selected mask.
    # Fail rather than emitting ambiguous systemd property syntax or masking
    # required executables/runtime. Absent aliases can be overmounted; live
    # verification checks the mount namespace again before opening the gate.
    paths = []
    for p in sorted(candidates, key=lambda x: (len(x.parts), str(x))):
        require(p != Path('/') and re.fullmatch(r'/[A-Za-z0-9_./@-]+', str(p)),
                'Unsupported private mount path: ' + str(p))
        require(not any(below(x, p) for x in required_paths()),
                'Private mount overlaps required system paths: ' + str(p))
        if not any(below(p, x) for x in paths):
            paths.append(p)
    return tuple(paths)


def deny_paths(home, project, snapshot=None):
    roots, mounts = snapshot if snapshot is not None else (protected_roots(home, project), mount_table())
    paths = mask_plan(roots, mounts)
    # A missing alias is optional, never a reason to drop an existing mask.
    result = []
    for p in paths:
        if os.path.lexists(p):
            require(p.resolve(strict=True) == p, 'Unexpected symlink in private mount path')
            result.append(str(p))
        else:
            result.append('-' + str(p))
    return ' '.join(result)


def gateway_properties(name, home, project, snapshot=None):
    safe_name(name)
    return ['Type=exec','DynamicUser=yes','User=cf-gw-'+name,
        'UMask=0077','KillMode=control-group','NoNewPrivileges=yes','CapabilityBoundingSet=',
        'ProtectControlGroups=yes','BindsTo=castom-firefoxd.service','After=castom-firefoxd.service',
        'PrivatePIDs=yes','ProtectProc=invisible','ProtectSystem=strict','ProtectHome=yes',
        'InaccessiblePaths='+deny_paths(home,project,snapshot), 'PrivateTmp=disconnected','PrivateDevices=yes',
        'ProtectKernelTunables=yes','ProtectKernelModules=yes','ProtectKernelLogs=yes','ProtectClock=yes',
        'RestrictNamespaces=yes','RestrictSUIDSGID=yes','MemoryMax=512M','TasksMax=64',
        'TimeoutStopSec=15s']

def visible_mount_id(path):
    # O_PATH inspects a mount without reading user data or opening special
    # files. fdinfo reports the mount ID even across a /proc/PID/root walk.
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return None
    try:
        info = Path('/proc/self/fdinfo') / str(fd)
        match = re.search(r'^mnt_id:\s+([0-9]+)$', info.read_text(), re.M)
        require(match, 'Cannot identify visible gateway mount')
        return int(match.group(1))
    finally:
        os.close(fd)


MOUNT_AUDIT_ATTEMPTS = 4


class MountSnapshotChanged(ValueError):
    """Only a final snapshot inconsistency, not a failed isolation check."""


def verify_private_paths(pid, home, project, original_regions):
    proc = Path('/proc') / str(pid)
    namespace = os.readlink(proc/'ns/mnt')
    require(namespace != os.readlink('/proc/self/ns/mnt'), 'Private mount namespace not confirmed')
    # A legitimate mount or unmount (for example ip netns add/delete)
    # can race the snapshot. Repeat the entire alias and mask audit against
    # fresh tables, never accept an unstable snapshot or retry a proven leak.
    for attempt in range(MOUNT_AUDIT_ATTEMPTS):
        if attempt:
            require(os.readlink(proc/'ns/mnt') == namespace,
                    'Mount namespace changed during gateway verification')
        try:
            verify_private_snapshot(proc, home, project, original_regions, namespace)
        except MountSnapshotChanged:
            if attempt + 1 == MOUNT_AUDIT_ATTEMPTS:
                raise
            print(f'Mount audit snapshot changed; retry {attempt+1}/{MOUNT_AUDIT_ATTEMPTS-1}',
                  flush=True)
            time.sleep(.075)
        else:
            return


def verify_private_snapshot(proc, home, project, original_regions, namespace):
    host = mount_table()
    roots = protected_roots(home, project)
    regions = private_regions(roots, host) | original_regions
    guest = mount_table((proc/'mountinfo').read_text())
    guest_ids = {m.id for m in guest}
    # Recompute in the gateway's own namespace, not merely the host view:
    # a bind alias can survive there after disappearing from the host table.
    for p, aliases in alias_candidates(regions, guest).items():
        visible = visible_mount_id(proc/'root'/str(p).lstrip('/'))
        require(visible is None or visible in guest_ids, 'Gateway path escaped mount view')
        require(visible not in aliases, 'Private mount still visible in gateway: ' + str(p))
    # Independently confirm each planned host mask no longer exposes the same
    # inode, including whole-volume masks and standard private roots.
    for p in mask_plan(roots, host):
        try:
            source = p.stat()
            visible = (proc/'root'/str(p).lstrip('/')).stat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        require((source.st_dev, source.st_ino) != (visible.st_dev, visible.st_ino),
                'Private path still visible in gateway: ' + str(p))
    require(os.readlink(proc/'ns/mnt') == namespace,
            'Mount namespace changed during gateway verification')
    final_host = mount_table()
    final_guest = mount_table((proc/'mountinfo').read_text())
    if final_host != host or final_guest != guest:
        raise MountSnapshotChanged('Mount topology changed during gateway verification')


def verify_process(name,owner,host_net,home,project,original_regions):
    st=state(name,'dns'); pid=int(st['MainPID']); require(pid>0,'Missing gateway PID')
    proc=Path('/proc')/str(pid)
    info=dict(l.split(':',1) for l in (proc/'status').read_text().splitlines() if ':' in l)
    uids=list(map(int,info['Uid'].split()))
    require(len(set(uids))==1 and uids[0] not in (0,owner),'Gateway UID is not independent')
    require(info['NSpid'].split()[-1]=='1' and len(info['NSpid'].split())>=2,'Private PID namespace not confirmed')
    require(int(info['CapEff'].strip(),16)==0 and int(info['CapBnd'].strip(),16)==0 and info['NoNewPrivs'].strip()=='1','Unexpected privilege state')
    require(os.readlink(proc/'ns/net')==host_net,'Gateway needs host network with BPF (not PrivateNetwork)')
    verify_private_paths(pid, home, project, original_regions)
    return uids[0]


# Trusted transparent worker primitives. Keep the existing host gateway's
# policy unchanged. All executable and configuration paths are controller-owned.
TUN_INTERFACE = 'tun0'
TUN_IPV4 = '172.29.150.1/30'
TUN_IPV6 = 'fd45:fe8a:6270::1/126'
TUN_DNS = '172.29.150.2'
TUN_HTTPS_HOST = 'api.ipify.org'
TUN_STUN_HOST = 'stun.cloudflare.com'
TUN_STUN_PORT = 3478
STUN_COOKIE = 0x2112a442
TUN_CAPS = 1 << 12
# sing-tun can write non-global unicast packets back before UDP routing.
# Reject IPv4 link-local UDP inside the profile namespace before tun0.
LINK_LOCAL_RULE = ('priority','1','to','169.254.0.0/16','ipproto','udp','prohibit')


def check_link_local_rule(rules):
    require(type(rules) is list and len(rules)>=2 and
            all(type(row) is dict and type(row.get('priority')) is int for row in rules),
            'Invalid IPv4 policy rules')
    local,guard=rules[:2]
    require(local.get('table') in ('local','255',255) and local.get('src')=='all'
            and local['priority']==0 and set(local)<={'priority','src','table','protocol'}
            and all(row['priority']>1 for row in rules[2:]),
            'Unexpected rule ahead of the link-local UDP guard')
    require(guard.get('ipproto') in ('udp','17',17) and
            {k:v for k,v in guard.items() if k not in ('protocol','ipproto')} ==
            dict(priority=1,src='all',dst='169.254.0.0',dstlen=16,action='prohibit'),
            'Missing or modified link-local UDP guard')


def verify_link_local_denial():
    # UDP connect does a route lookup without transmitting a datagram.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        require(sock.connect_ex(('169.254.1.42',19042))==errno.EACCES,
                'Expected kernel refusal of link-local UDP')


def tun_config(dns, mode, udp='off'):
    dns, mode = _dns.settings({'dns': dns, 'ip_mode': mode})
    strategy = 'ipv4_only' if mode == 'ipv4' else 'prefer_ipv4'
    rules = []
    if mode == 'ipv4':
        rules.append({'inbound':'tun-in','ip_version':6,'action':'reject'})
    rules.extend([
        {'inbound':'tun-in','port':53,'action':'hijack-dns'},
        {'inbound':'tun-in','network':'udp','action':'reject'},
        {'inbound':'tun-in','port':853,'action':'reject'},
    ])
    outbound={'type':'socks','tag':'protected','server':'127.0.0.1',
              'server_port':1080,'version':'5','network':'tcp'}
    if udp_policy(udp,'tun','SOCKS5')!='off':
        # Intercept DNS before UDP routing. Retain the TCP/853 rejection.
        rules[-2:-1]=udp_rules('tun-in','protected')
        enable_uot(outbound)
    return {
        'log': {'level':'info'},
        'inbounds': [{
            'type':'tun','tag':'tun-in','interface_name':TUN_INTERFACE,
            'address':[TUN_IPV4]+([TUN_IPV6] if mode=='dual' else []),
            'mtu':1400,'stack':'gvisor','auto_route':False,'dns_mode':'disabled',
        }],
        'outbounds':[outbound],
        'dns': {'servers':[{'type':'https','tag':'remote-dns','server':dns['ip'],
                            'server_port':dns['port'],'path':dns['path'],
                            'tls':{'enabled':True,'server_name':dns['host'],'insecure':False},
                            'detour':'protected'}],
                'final':'remote-dns','strategy':strategy,'timeout':'8s'},
        'route':{'rules':rules,'final':'protected','default_domain_resolver':'remote-dns'},
    }


def tun_identity(name):
    name = safe_name(name)
    token = unit_token(name)
    require(token is not None, 'TUN requires a protected unit generation')
    return 'castom-firefox4-tun-'+name+'-'+token+'.service', 'cf-tun-'+token


def tun_properties(name, home, project, snapshot, binary=None):
    binary = BIN if binary is None else binary
    require(binary in (BIN,CANDIDATE), 'Invalid trusted TUN binary')
    service, account = tun_identity(name)
    # DynamicUser may reuse a static NSS account. Never launch into one.
    for lookup in (pwd.getpwnam,grp.getgrnam):
        try:
            lookup(account)
        except KeyError:
            pass
        else:
            raise ValueError('TUN account already exists: '+account)
    relay = unit(name,'relay-netns')
    require(relay.endswith('-'+account.removeprefix('cf-tun-')+'.service'),
            'TUN unit generation changed')
    masks = deny_paths(home,project,snapshot) + ' /run/castom-firefoxd /run/netns'
    return [
        'Type=exec','DynamicUser=yes','User='+account,'Group='+account,
        'UMask=0077','KillMode=control-group','TimeoutStopSec=15s',
        'NoNewPrivileges=yes','CapabilityBoundingSet=CAP_NET_ADMIN',
        'AmbientCapabilities=CAP_NET_ADMIN','RestrictNamespaces=yes',
        'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK',
        'ProtectSystem=strict','ProtectHome=yes','PrivateMounts=yes',
        'PrivatePIDs=yes','ProtectProc=invisible','PrivateTmp=disconnected',
        'InaccessiblePaths='+masks,'PrivateDevices=yes','BindPaths=/dev/net/tun',
        'DevicePolicy=closed','DeviceAllow=/dev/net/tun rw',
        'ProtectControlGroups=yes','ProtectKernelTunables=yes',
        'ProtectKernelModules=yes','ProtectKernelLogs=yes','ProtectClock=yes',
        'RestrictSUIDSGID=yes','MemoryMax=512M','TasksMax=64','LimitCORE=0',
        'IPAddressDeny=any','IPAddressAllow=127.0.0.1/32',
        'NetworkNamespacePath=/run/netns/'+ns(name),
        'BindsTo=castom-firefoxd.service '+relay,
        'After=castom-firefoxd.service '+relay,
        'LoadCredential=tun.json:'+str(RUNS/name/'tun.json'),
    ], [str(binary),'run','-c','/run/credentials/'+service+'/tun.json']


def stage_tun_config(name, dns, mode, udp='off'):
    # Configuration is constructed by root from validated data, never loaded
    # from the application tree or from an arbitrary path supplied by RPC.
    tun_identity(name)
    directory = RUNS/safe_name(name)
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022 and directory.resolve() == directory,
            'Unsafe TUN configuration directory')
    path = directory/'tun.json'
    data = (json.dumps(tun_config(dns,mode,udp),sort_keys=True)+'\n').encode('ascii')
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return hashlib.sha256(data).hexdigest()


def check_tun_links(links, mode):
    require(mode in ('dual','ipv4'),'Invalid IP mode')
    require(type(links) is list and len(links) == 2
            and {link['ifname'] for link in links} == {'lo',TUN_INTERFACE},
            'Unexpected TUN namespace interfaces')
    for link in links:
        require('UP' in link.get('flags',[]),'TUN namespace interface not up')
    tun = next(link for link in links if link['ifname']==TUN_INTERFACE)
    expected = {ipaddress.ip_interface(TUN_IPV4)}
    if mode=='dual':
        expected.add(ipaddress.ip_interface(TUN_IPV6))
    addresses = {ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                 for a in tun.get('addr_info',[]) if a['family'] in ('inet','inet6')}
    require({a for a in addresses if a.version==4 or not a.ip.is_link_local}==expected,
            'Unexpected TUN addresses')


def check_tun_routes(routes4, routes6, mode):
    require(mode in ('dual','ipv4'),'Invalid IP mode')
    for routes, expected in ((routes4,True),(routes6,mode=='dual')):
        require(type(routes) is list,'Invalid route data')
        if not expected:
            require(not routes,'Unexpected IPv6 default route')
        else:
            require(len(routes)==1 and routes[0].get('dst')=='default'
                    and routes[0].get('dev')==TUN_INTERFACE
                    and not routes[0].get('gateway') and not routes[0].get('nexthops'),
                    'Default route is not exclusively through TUN')


def verify_tun_topology(name, mode):
    check_tun_links(json.loads(cmd('ip','-j','-n',ns(name),'addr','show').stdout),mode)
    check_tun_routes(*(json.loads(cmd('ip','-j',family,'-n',ns(name),
                                      'route','show','default').stdout)
                       for family in ('-4','-6')),mode)


def tun_filter_check(text):
    rows = [line.split() for line in text.splitlines() if line.strip()]
    for hook, program in [('cgroup_inet_ingress','sd_fw_ingress'),
                          ('cgroup_inet_egress','sd_fw_egress'),
                          ('cgroup_device','sd_devices')]:
        require(any(len(row)>=3 and row[0].isdigit() and row[1]==hook
                    and row[-1]==program for row in rows),'Missing TUN filter: '+hook)


def tun_unit_snapshot(name):
    service, account = tun_identity(name)
    fields = ('Id','LoadState','ActiveState','MainPID','InvocationID',
              'ControlGroup','DynamicUser','User','Group')
    args = [item for field in fields for item in ('-p',field)]
    output = cmd('systemctl','show','--no-pager',*args,service,timeout=5).stdout
    info = {}
    for line in output.splitlines():
        key,sep,value = line.partition('=')
        require(sep and key not in info,'Malformed TUN unit record')
        info[key] = value
    require(set(fields)<=info.keys() and info['Id']==service
            and info['LoadState']=='loaded' and info['ActiveState']=='active'
            and info['DynamicUser']=='yes' and info['User']==info['Group']==account
            and info['ControlGroup']=='/system.slice/'+service,
            'Unexpected TUN unit identity')
    require(info['MainPID'].isascii() and info['MainPID'].isdecimal()
            and int(info['MainPID'])>0 and re.fullmatch(r'[0-9a-f]{32}',info['InvocationID'])
            and info['InvocationID']!='0'*32,'Missing TUN invocation identity')
    return info


def check_tun_privileges(info, uid, gid, owner, gateway_uid):
    require(type(uid) is int and uid>0 and uid not in (owner,gateway_uid)
            and type(gid) is int and gid>0,'TUN worker UID is not independent')
    require(list(map(int,info['Uid'].split()))==[uid]*4
            and list(map(int,info['Gid'].split()))==[gid]*4
            and set(map(int,info['Groups'].split()))<={gid},'Unexpected TUN worker IDs')
    require(all(int(info[k],16)==TUN_CAPS for k in ('CapEff','CapPrm','CapBnd'))
            and all(int(info[k],16)&~TUN_CAPS==0 for k in ('CapInh','CapAmb')),
            'Unexpected TUN capability state')
    require(info['NoNewPrivs'].strip()=='1' and info['Seccomp'].strip()=='2',
            'TUN syscall or privilege restriction missing')
    nested=info['NSpid'].split()
    require(len(nested)>=2 and nested[-1]=='1','Private TUN PID namespace not confirmed')


def verify_tun_process(name, owner, gateway_uid, expected_net, home, project,
                       original_regions, config_digest, expected_invocation=None, binary=None):
    binary = BIN if binary is None else binary
    require(binary in (BIN,CANDIDATE), 'Invalid trusted TUN binary')
    info=tun_unit_snapshot(name)
    pid=int(info['MainPID'])
    invocation=(pid,info['InvocationID'])
    require(expected_invocation is None or invocation==expected_invocation,
            'TUN worker invocation changed')
    service,account=tun_identity(name)
    user=pwd.getpwnam(account)
    group=grp.getgrnam(account)
    require(user.pw_gid==group.gr_gid,'Unexpected TUN dynamic group')
    proc=Path('/proc')/str(pid)
    status=dict(line.split(':',1) for line in (proc/'status').read_text().splitlines() if ':' in line)
    check_tun_privileges(status,user.pw_uid,group.gr_gid,owner,gateway_uid)
    require(os.readlink(proc/'ns/net')==expected_net
            and expected_net!=os.readlink('/proc/self/ns/net')
            and os.readlink(proc/'ns/pid')!=os.readlink('/proc/self/ns/pid'),
            'TUN worker namespace mismatch')
    require(os.readlink(proc/'exe')==str(binary),'Unexpected TUN executable')
    require((proc/'cgroup').read_text().strip()=='0::'+info['ControlGroup'],
            'Unexpected TUN worker cgroup')
    tun_filter_check(cmd('bpftool','cgroup','show','/sys/fs/cgroup'+info['ControlGroup']).stdout)
    verify_private_paths(pid,home,project,original_regions)
    # The TUN worker does not need the managed controller socket, other
    # sessions' credentials or any namespace handles inside its mount view.
    for path in (RUNTIME,Path('/run/netns')):
        try:
            visible=(proc/'root'/str(path).lstrip('/')).stat()
            source=path.stat()
        except (FileNotFoundError,NotADirectoryError):
            continue
        require((source.st_dev,source.st_ino)!=(visible.st_dev,visible.st_ino),
                'Protected runtime path visible in TUN worker')
    host_dev=Path('/dev').stat()
    guest_dev=(proc/'root/dev').stat()
    require((host_dev.st_dev,host_dev.st_ino)!=(guest_dev.st_dev,guest_dev.st_ino),
            'Private TUN device mount not confirmed')
    node=(proc/'root/dev/net/tun').stat()
    require(stat.S_ISCHR(node.st_mode) and node.st_rdev==Path('/dev/net/tun').stat().st_rdev,
            'Unexpected TUN device')
    require(re.fullmatch(r'[0-9a-f]{64}',config_digest)
            and binary_hash(proc/'root/run/credentials'/service/'tun.json')==config_digest,
            'TUN credential mismatch')
    require(tun_unit_snapshot(name)==info,'TUN worker changed during verification')
    return invocation,user.pw_uid


def tun_dns_address(timeout=4, host=TUN_HTTPS_HOST):
    # Fixed DNS query from the unprivileged namespace probe, never host DNS.
    import secrets
    require(host in (TUN_HTTPS_HOST,TUN_STUN_HOST),'Unexpected TUN probe hostname')
    ident=secrets.randbelow(65536)
    question=b''.join(bytes([len(part)])+part.encode() for part in host.split('.'))+b'\x00\x00\x01\x00\x01'
    query=struct.pack('!6H',ident,0x0100,1,0,0,0)+question
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((TUN_DNS,53))
        sock.sendall(query)
        packet=sock.recv(65535)
    require(len(packet)>=12,'Short TUN DNS reply')
    rid,flags,qd,an,_,_=struct.unpack_from('!6H',packet)
    require(rid==ident and flags&0x820f==0x8000 and qd==1
            and packet[12:12+len(question)]==question,'Invalid protected TUN DNS reply')

    def dns_name(offset):
        labels=[]; end=None; seen=set()
        for _ in range(128):
            require(offset<len(packet) and offset not in seen,'Invalid TUN DNS name')
            seen.add(offset)
            size=packet[offset];offset+=1
            if size==0:
                return '.'.join(labels).lower(),end if end is not None else offset
            if size&0xc0==0xc0:
                require(offset<len(packet),'Short TUN DNS pointer')
                if end is None:end=offset+1
                pointer=((size&0x3f)<<8)|packet[offset]
                require(12<=pointer<offset-1,'Invalid TUN DNS pointer')
                offset=pointer
                continue
            require(0<size<=63 and offset+size<=len(packet),'Invalid TUN DNS label')
            label=packet[offset:offset+size].decode('ascii')
            require(re.fullmatch(r'[A-Za-z0-9_-]+',label),'Invalid TUN DNS label')
            labels.append(label);offset+=size
            require(sum(len(x)+1 for x in labels)<=254,'TUN DNS name too long')
        raise ValueError('TUN DNS name too long')

    offset=12+len(question)
    addresses={}; aliases={}
    for _ in range(an):
        owner,offset=dns_name(offset)
        require(offset+10<=len(packet),'Short TUN DNS answer')
        kind,cls,_,length=struct.unpack_from('!HHIH',packet,offset);offset+=10
        require(offset+length<=len(packet),'Short TUN DNS data')
        if cls==1 and kind==1:
            require(length==4,'Invalid TUN DNS IPv4 record')
            addresses.setdefault(owner,[]).append(ipaddress.IPv4Address(packet[offset:offset+4]))
        if cls==1 and kind==5:
            alias,end=dns_name(offset)
            require(end==offset+length and alias,'Invalid TUN DNS CNAME')
            require(owner not in aliases or aliases[owner]==alias,'Ambiguous TUN DNS CNAME')
            aliases[owner]=alias
        offset+=length
    owner=host; seen=set()
    for _ in range(16):
        require(owner not in seen,'TUN DNS CNAME loop')
        seen.add(owner)
        if owner in addresses:
            require(owner not in aliases,'Ambiguous TUN DNS answer')
            require(all(public_ipv4(address) for address in addresses[owner]),
                    'Unexpected TUN DNS address')
            return str(addresses[owner][0])
        require(owner in aliases,'No IPv4 answer from protected TUN DNS')
        owner=aliases[owner]
    raise ValueError('TUN DNS CNAME chain too long')


def public_ipv4(address):
    return (isinstance(address,ipaddress.IPv4Address) and address.is_global
            and not any(address in ipaddress.IPv4Network(cidr) for cidr in UDP_DENIED_CIDRS))


def tun_readiness_dns(initial=False):
    # The interface monitor can cancel the first DNS exchange while settling
    # onto tun0. Retransmit once on timeout, with a new socket and query ID,
    # within the original DNS time budget. Later parent attempts retain the
    # full single-query timeout. Invalid responses are never retried here.
    if not initial:
        return tun_dns_address()
    deadline=time.monotonic()+4.0
    try:
        return tun_dns_address(timeout=1.0)
    except TimeoutError:
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise
        return tun_dns_address(timeout=remaining)


def verify_probe_identity(expected_net):
    require(os.getuid()!=0 and re.fullmatch(r'net:\[[0-9]+\]',expected_net)
            and os.readlink('/proc/self/ns/net')==expected_net,'Unexpected TUN probe identity')
    info=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    require(all(int(info[key],16)==0 for key in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'))
            and info['NoNewPrivs'].strip()=='1','TUN readiness probe must be unprivileged')


def tun_readiness_probe(expected_net, initial=False):
    verify_probe_identity(expected_net)
    address=tun_readiness_dns(initial=initial)
    common=['-q','--ipv4','--proto','=https','--fail','--silent','--show-error',
            '--max-time','8','--max-filesize','128','--resolve',
            TUN_HTTPS_HOST+':443:'+address]
    answers={}
    for mode, flags in (
        ('socks', ['--noproxy','','--socks5','127.0.0.1:1080']),
        ('tun', ['--noproxy','*','--proxy','']),
    ):
        result=cmd('curl',*common,*flags,'https://'+TUN_HTTPS_HOST,timeout=13)
        answers[mode]=str(ipaddress.IPv4Address(result.stdout.strip()))
    return answers


def stun_mapped_ipv4(packet, transaction):
    require(len(packet)>=20,'Short STUN response')
    kind,length,cookie,received=struct.unpack_from('!HHI12s',packet)
    require(kind==0x0101 and cookie==STUN_COOKIE and received==transaction
            and length==len(packet)-20 and length%4==0,'Invalid STUN response')
    pos=20; mapped=None
    while pos<len(packet):
        require(pos+4<=len(packet),'Short STUN attribute')
        kind,size=struct.unpack_from('!HH',packet,pos);pos+=4
        require(pos+(size+3)//4*4<=len(packet),'Truncated STUN attribute')
        value=packet[pos:pos+size];pos+=(size+3)//4*4
        if kind!=0x0020:continue
        require(mapped is None and size==8 and value[:2]==b'\x00\x01',
                'Invalid or duplicate IPv4 XOR-MAPPED-ADDRESS')
        port,address=struct.unpack_from('!HI',value,2)
        require(port^(STUN_COOKIE>>16)!=0,'Invalid STUN mapped port')
        mapped=ipaddress.IPv4Address(address^STUN_COOKIE)
        require(public_ipv4(mapped),'Non-public STUN mapped IPv4 address')
    require(mapped is not None,'Missing STUN mapped address')
    return str(mapped)


def tun_udp_readiness_probe(expected_net):
    verify_probe_identity(expected_net)
    verify_link_local_denial()
    address=ipaddress.IPv4Address(tun_dns_address(host=TUN_STUN_HOST))
    require(public_ipv4(address),'Unexpected STUN target')
    import secrets
    transactions=[secrets.token_bytes(12),secrets.token_bytes(12)]
    require(transactions[0]!=transactions[1],'Duplicate STUN transaction')
    answers=[]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((str(address),TUN_STUN_PORT))
        for transaction in transactions:
            sock.sendall(struct.pack('!HHI12s',1,0,STUN_COOKIE,transaction))
            answers.append(stun_mapped_ipv4(sock.recv(65535),transaction))
    return {'stun':answers}


def tun_readiness_main(expected_net, initial=False, udp=False):
    # This subprocess is deliberately retried by the privileged parent.
    # An expected network failure is a nonzero exit, not an uncaught Python
    # exception (which desktop crash reporters can mistake for a broker crash).
    try:
        answer=tun_udp_readiness_probe(expected_net) if udp else tun_readiness_probe(expected_net,initial=initial)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        detail=' '.join(str(exc).split())[:500]
        print(f'ERROR: TUN readiness: {type(exc).__name__}: {detail}',file=sys.stderr,flush=True)
        return 1
    print(json.dumps(answer,sort_keys=True),flush=True)
    return 0


def startup_phase(name, phase, started):
    now = time.monotonic()
    print(f'STARTUP {name} {phase}: {max(0, now-started)*1000:.0f} ms', flush=True)
    return now


def wait_tun_readiness(name, uid, gid, expected_net, socks_ip, verify_worker, attempts=4):
    require(type(uid) is int and uid>0 and type(gid) is int and gid>0
            and type(attempts) is int and 1<=attempts<=4,'Invalid TUN readiness request')
    socks_ip=str(ipaddress.IPv4Address(socks_ip))
    require(re.fullmatch(r'net:\[[0-9]+\]',expected_net)
            and expected_net!=os.readlink('/proc/self/ns/net'),'Invalid TUN readiness namespace')
    for attempt in range(attempts):
        tick=time.monotonic()
        verify_worker()
        tick=startup_phase(name, f'readiness-audit-{attempt+1}', tick)
        try:
            answer=cmd('ip','netns','exec',ns(name),'/usr/bin/setpriv',
                       f'--reuid={uid}',f'--regid={gid}','--clear-groups',
                       '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all',
                       '--no-new-privs','/usr/bin/python3','-I','-B',LIB/'daemon.py',
                       '--tun-readiness-initial' if attempt==0 else '--tun-readiness',
                       expected_net,timeout=32).stdout.strip()
            pair=json.loads(answer)
            require(type(pair) is dict and set(pair)=={'socks','tun'},'Invalid TUN probe reply')
            control=str(ipaddress.IPv4Address(pair['socks']))
            actual=str(ipaddress.IPv4Address(pair['tun']))
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            detail=' '.join(str(exc).split())[:500]
            startup_phase(name, f'readiness-failed-{attempt+1}', tick)
            print(f'TUN readiness attempt {attempt+1}/{attempts} failed: {detail}',file=sys.stderr,flush=True)
            if attempt+1==attempts:raise ValueError('Protected TUN readiness failed') from exc
            time.sleep(1)
            continue
        require(actual==control==socks_ip,'TUN readiness exit IP differs from SOCKS')
        tick=startup_phase(name, f'readiness-probe-{attempt+1}', tick)
        verify_worker()
        startup_phase(name, 'readiness-final-audit', tick)
        return actual


def wait_tun_udp_readiness(name,uid,gid,expected_net,socks_ip,verify_worker):
    require(type(uid) is int and uid>0 and type(gid) is int and gid>0,
            'Invalid UDP readiness identity')
    require(re.fullmatch(r'net:\[[0-9]+\]',expected_net)
            and expected_net!=os.readlink('/proc/self/ns/net'),'Invalid UDP readiness namespace')
    require(public_ipv4(ipaddress.IPv4Address(socks_ip)),'Invalid SOCKS control address')
    # No automatic fallback. A mismatched exit is fatal, not retried.
    for attempt in range(2):
        tick=time.monotonic()
        verify_worker()
        try:
            result=cmd('ip','netns','exec',ns(name),'/usr/bin/setpriv',
                       f'--reuid={uid}',f'--regid={gid}','--clear-groups',
                       '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all',
                       '--no-new-privs','/usr/bin/python3','-I','-B',LIB/'daemon.py',
                       '--tun-udp-readiness',expected_net,timeout=16)
            data=json.loads(result.stdout)
            require(type(data) is dict and set(data)=={'stun'}
                    and type(data['stun']) is list and len(data['stun'])==2,
                    'Invalid UDP readiness reply')
            addresses=[ipaddress.IPv4Address(ip) for ip in data['stun']]
            require(all(public_ipv4(ip) for ip in addresses),'Invalid UDP readiness address')
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            startup_phase(name,f'udp-readiness-failed-{attempt+1}',tick)
            if attempt==1:raise ValueError('Protected UDP readiness failed; check SOCKS5 UoT v2 support') from exc
            continue
        require(all(str(ip)==socks_ip for ip in addresses),'UDP readiness exit IP differs from SOCKS')
        verify_worker()
        startup_phase(name,'udp-readiness-verified',tick)
        return


class Broker:
    def __init__(self, config):
        require(type(config['uid']) is int and config['uid'] > 0, 'Invalid allowed UID')
        self.uid = config['uid']
        self.last_verified = {}
        self.launch_regions = {}
        self.tun_sessions = {}
        self.audit_counts = {}
        self.last_reap = float('-inf')
        user = pwd.getpwuid(self.uid)
        require(user.pw_gid > 0, 'Invalid primary group')
        self.gid, self.home, self.user = user.pw_gid, user.pw_dir, user.pw_name
        self.project = Path(config['project'])
        require(self.project.is_absolute() and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(self.project)), 'Invalid project path')
        require(re.fullmatch(r'/[A-Za-z0-9_./-]+', self.home), 'Invalid home path')

    def browser_command(self, name):
        return ['/usr/bin/bash', self.project/'app/core/launch-netns.sh', safe_name(name)]

    def run_unit(self, name, part, properties, args, env=None, restricted=True):
        require(part!='tun','Use the dedicated TUN worker launch path')
        existing = state(name, part)
        require(existing.get('LoadState') == 'not-found' and
                existing.get('ActiveState') == 'inactive' and existing.get('MainPID') == '0',
                'Transient unit identity is already loaded: ' + unit(name, part))
        if part == 'dns':
            require(restricted and env is None, 'Unexpected gateway launch parameters')
            account = 'cf-gw-' + safe_name(name)
            for lookup in (pwd.getpwnam, grp.getgrnam):
                try:
                    lookup(account)
                except KeyError:
                    pass
                else:
                    raise ValueError('Gateway account already exists: ' + account)
            snapshot = (protected_roots(self.home, self.project), mount_table())
            self.launch_regions[name] = private_regions(*snapshot)
            common = gateway_properties(name, self.home, self.project, snapshot)
            opts = ['--unit=' + unit(name,part), '--collect', '--expand-environment=no']
            opts += ['--property=' + x for x in common + properties]
            cmd('systemd-run', *opts, '--', *args)
            verify_process(name, self.uid, os.readlink('/proc/self/ns/net'), self.home, self.project, self.launch_regions[name])
            return
        common = ['Type=exec', f'User={self.uid}', f'Group={self.gid}', 'UMask=0077', 'KillMode=control-group']
        if part in ('relay-host', 'relay-netns'):
            # socat handles SIGTERM and exits with 128 + SIGTERM instead of
            # terminating directly from the signal. This is a normal relay stop.
            common.append('SuccessExitStatus=143')
        if restricted:
            deps = ['castom-firefoxd.service']
            if part == 'relay-host':
                deps.append(unit(name,'dns'))
            elif part == 'relay-netns':
                deps.append(unit(name,'relay-host'))
            common += ['NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'ProtectControlGroups=yes',
                       'BindsTo='+' '.join(deps), 'After='+' '.join(deps)]
        args1 = ['--unit=' + unit(name, part), '--collect', '--expand-environment=no']
        args1 += ['--property=' + x for x in common + properties]
        args1 += ['--setenv=' + k + '=' + v for k, v in (env or {}).items()]
        try:
            cmd('systemd-run', *args1, '--', *args)
        except BaseException:
            if part == 'browser':
                # systemd-run may time out or report an error *after* the
                # manager creates the transient unit. The absence check
                # above and the unique generation scope this cleanup.
                try:
                    stop_started_browser(name)
                except Exception as cleanup:
                    print(f'Browser launch cleanup {name}: {cleanup}', flush=True)
            raise

    def start_tun(self,name,session,target_ns,binary):
        tick=time.monotonic()
        require(namespace_identity(name)==target_ns,'TUN namespace changed before launch')
        existing=state(name,'tun')
        require(existing.get('LoadState')=='not-found' and existing.get('MainPID')=='0'
                and existing.get('ActiveState')=='inactive','TUN unit identity is already loaded')
        snapshot=(protected_roots(self.home,self.project),mount_table())
        udp=udp_policy(session.get('udp_mode','off'),'tun',session.get('protocol','SOCKS5'))
        digest=stage_tun_config(name,session['dns'],session['ip_mode'],udp)
        props,argv=tun_properties(name,self.home,self.project,snapshot,binary)
        cmd('systemd-run','--unit='+unit(name,'tun'),'--collect','--expand-environment=no',
            *['--property='+p for p in props],'--',*argv)
        def ready():
            links=json.loads(cmd('ip','-j','-n',ns(name),'addr','show').stdout)
            require({link['ifname'] for link in links}<={'lo',TUN_INTERFACE},
                    'Unexpected namespace link during TUN startup')
            try:check_tun_links(links,session['ip_mode'])
            except ValueError:return False
            return True
        self.wait(name,'tun',ready,seconds=20)
        tick=startup_phase(name, 'tun-device-ready', tick)
        _,gateway_uid=self.verify_gateway(name,session)
        record=dict(net=target_ns,regions=private_regions(*snapshot),
                    digest=digest,binary=binary,invocation=None,gateway_uid=gateway_uid,udp_mode=udp)
        invocation,uid=verify_tun_process(name,self.uid,gateway_uid,target_ns,self.home,
                                self.project,record['regions'],digest,binary=binary)
        record.update(invocation=invocation,uid=uid)
        self.tun_sessions[name]=record
        if udp=='uot-v2':
            cmd('ip','-4','-n',ns(name),'rule','add',*LINK_LOCAL_RULE)
        for family in ['-4']+(['-6'] if session['ip_mode']=='dual' else []):
            cmd('ip',family,'-n',ns(name),'route','add','default','dev',TUN_INTERFACE)
        self.verify_tun(name,session,gateway_uid)
        tick=startup_phase(name, 'tun-route-and-worker-audit', tick)
        wait_tun_readiness(name,self.uid,self.gid,target_ns,session['external_ip_at_start'],
                           lambda:self.verify_tun(name,session,gateway_uid),attempts=4)
        if udp!='off':
            def verify_udp_path():
                _,current_uid=self.verify_gateway(name,session)
                require(current_uid==gateway_uid,'UDP gateway identity changed')
                self.verify_tun(name,session,current_uid)
            wait_tun_udp_readiness(name,self.uid,self.gid,target_ns,
                                   session['external_ip_at_start'],verify_udp_path)
            session['udp_verified_at_start']=True
        (RUNS/name/'tun.json').unlink()
        startup_phase(name, 'tun-data-plane-total', tick)
        return uid

    def verify_tun(self,name,session,gateway_uid):
        record=self.tun_sessions.get(name)
        require(record is not None and record['gateway_uid']==gateway_uid,
                'Missing verified TUN baseline or gateway identity changed')
        require(session.get('udp_mode','off')==record.get('udp_mode','off'),
                'Verified UDP policy changed')
        require(namespace_identity(name)==record['net'],'TUN namespace identity changed')
        for part in BASE_NETWORK:
            require(state(name,part)['ActiveState']=='active','TUN relay or gateway lost: '+part)
        verify_tun_topology(name,session['ip_mode'])
        if record.get('udp_mode')=='uot-v2':
            check_link_local_rule(json.loads(cmd('ip','-j','-4','-n',ns(name),'rule','show').stdout))
        identity,uid=verify_tun_process(name,self.uid,gateway_uid,record['net'],self.home,
                  self.project,record['regions'],record['digest'],record['invocation'],record['binary'])
        require(identity==record['invocation'] and uid==record['uid'],'TUN worker identity changed')
        return uid

    def verify_network(self,name,session):
        try:
            output,uid=self.verify_gateway(name,session)
            mode=session.get('network_mode','socks')
            require(mode in ('socks','tun'),'Unknown managed network mode')
            udp=udp_policy(session.get('udp_mode','off'),mode,session.get('protocol','SOCKS5'))
            require(udp=='off' or session.get('udp_verified_at_start') is True,
                    'Missing UDP startup proof')
            if mode=='tun':
                self.verify_tun(name,session,uid)
            else:
                current=state(name,'tun')
                require(current['ActiveState']=='inactive' and current['MainPID']=='0',
                        'Unexpected TUN worker in SOCKS session')
            return output,uid
        except Exception as exc:
            self.last_verified.pop(name,None)
            self.stop_network(name)
            raise ValueError('Network verification failed; network stopped: '+str(exc)) from exc

    def stop_network(self, name):
        path = RUNS / safe_name(name)
        if not path.is_dir() or path.is_symlink():
            require(not os.path.lexists(path), 'Unsafe session state')
            # Older versions could remove the completed session while leaving
            # failed transient units behind. An explicit Stop can clear only an
            # already stopped profile; status reads never hide these failures.
            require(not os.path.lexists(pin_for(name)), 'Profile BPF pins remain; inspect controller journal')
            require(not pids(name), 'Namespace still has processes: ' + ns(name))
            for part in PARTS:
                current = state(name, part)
                require(current['ActiveState'] in ('inactive', 'failed') and current['MainPID'] == '0',
                        'Service still running: ' + unit(name, part))
            for part in PARTS:
                reset_stopped_unit(name, part)
            idle(name)
            return
        errors = []
        for part in ('tun','relay-netns', 'relay-host', 'dns'):
            try:
                current = state(name, part)
                if current.get('LoadState') != 'not-found':
                    cmd('systemctl', 'stop', unit(name, part), timeout=40)
                reset_stopped_unit(name, part)
            except Exception as exc:
                errors.append(part+': '+str(exc))
        require(not errors, '; '.join(errors))
        (RUNS/name/'gateway.json').unlink(missing_ok=True)
        (RUNS/name/'tun.json').unlink(missing_ok=True)
        self.last_verified.pop(name,None)

    def remove_run(self, name):
        require(not pids(name), 'Namespace still has processes: ' + ns(name))
        reset_stopped_unit(name, 'browser')
        idle(name)
        require(shutil.rmtree.avoids_symlink_attacks, 'Safe rmtree unavailable')
        # Only a completely stopped, controller-owned TUN namespace may be
        # deleted. Keep a marker on any failure for the next cleanup attempt.
        path=RUNS/safe_name(name)
        reject_orphan_units(name)
        if (path/'tun-session').exists() and ns_exists(name):
            expected=(path/'tun-session').read_text().strip()
            require(re.fullmatch(r'net:\[[0-9]+\]',expected),
                    'TUN cleanup namespace identity unverified; inspect controller journal')
            require(namespace_identity(name)==expected,'TUN cleanup namespace changed')
            require(not pids(name),'Namespace still has processes: '+ns(name))
            cmd('ip','netns','delete',ns(name))
            require(not ns_exists(name),'TUN namespace still exists')
        cleanup_pins(name)
        shutil.rmtree(path)
        self.last_verified.pop(name, None)
        self.audit_counts.pop(name, None)
        self.launch_regions.pop(name, None)
        self.tun_sessions.pop(name,None)

    def reap(self):
        for path in RUNS.iterdir():
            if not NAME.fullmatch(path.name) or path.name == 'test' or not path.is_dir() or path.is_symlink():
                continue
            try:
                if not browser_present(path.name):
                    self.stop_network(path.name)
                    if not pids(path.name):
                        self.remove_run(path.name)
            except Exception as e:
                print(f'Cleanup {path.name}: {e}', flush=True)

    def verify_gateway(self, name, session):
        """Fresh checks; timestamps schedule audits, never authorize RPC replies."""
        try:
            _, ids = pin_programs(name, session['upstream_ip'], session['upstream'], load=False)
            output = verify(name, ids)
            require(name in self.launch_regions, 'Missing verified gateway mount baseline')
            uid = verify_process(name, self.uid, os.readlink('/proc/self/ns/net'), self.home, self.project, self.launch_regions[name])
        except Exception as exc:
            self.last_verified.pop(name, None)
            self.stop_network(name)
            raise ValueError('BPF verification failed; network stopped: '+str(exc)) from exc
        self.last_verified[name] = time.monotonic()
        return output, uid

    def maintenance(self):
        """Cooperative maintenance between RPCs, never concurrent with start/stop."""
        if time.monotonic() - self.last_reap >= REAP_INTERVAL:
            self.reap()
            self.last_reap = time.monotonic()
        for path in RUNS.iterdir():
            name = path.name
            if not NAME.fullmatch(name) or name == 'test' or not path.is_dir() or path.is_symlink():
                continue
            if time.monotonic() - self.last_verified.get(name, float('-inf')) < AUDIT_INTERVAL:
                continue
            try:
                try:
                    active = state(name, 'dns')['ActiveState']
                    if active in ('inactive', 'failed'):
                        self.last_verified.pop(name, None)
                        if (path/'tun-session').exists() and any(
                                state(name,part)['ActiveState'] not in ('inactive','failed')
                                for part in ('tun','relay-netns','relay-host')):
                            self.stop_network(name)
                        continue
                    require(active == 'active', 'Gateway not confirmed active')
                    session = json.loads((path/'session.json').read_text())
                except Exception as exc:
                    self.last_verified.pop(name, None)
                    self.stop_network(name)
                    raise ValueError('Gateway state not verified; network stopped: '+str(exc)) from exc
                self.verify_network(name, session)
                self.audit_counts[name] = self.audit_counts.get(name, 0) + 1
            except Exception as exc:
                print(f'Periodic gateway audit {name}: {exc}', flush=True)

    def wait(self, name, part, predicate, seconds=12):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            require(state(name, part)['ActiveState'] == 'active', 'Service failed: ' + unit(name, part))
            if predicate():
                return
            time.sleep(.15)
        raise RuntimeError('Timeout: ' + unit(name, part))

    def start(self, name, req, trial=False, disposable=False):
        started=tick=time.monotonic()
        browser=req.get('browser','firefox')
        title=browser_type(browser)[0]
        require(not trial or 'browser' not in req, 'Browser selection is not allowed in an update probe')
        mode='tun' if trial else req.get('network_mode','socks')
        require(mode in ('socks','tun'),'Invalid network mode')
        udp=udp_policy(req.get('udp_mode','off'),mode,endpoint(req['endpoint'])['kind'])
        require(not trial or udp=='off' or disposable,'UDP trials must be disposable')
        self.reap()
        self.last_verified.pop(name, None)
        idle(name)
        reject_orphan_units(name)
        if trial:
            all_idle()
            PROOF.unlink(missing_ok=True)
            require(CANDIDATE.is_file() and not CANDIDATE.is_symlink(), 'No staged sing-box candidate')
            info=CANDIDATE.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o755 and info.st_nlink==1,'Unsafe staged candidate')
            trial_hash=binary_hash(CANDIDATE)
            authorization=binary_hash(TRUST)
        path = RUNS / name
        require(not os.path.lexists(path), 'Stale session state; inspect daemon journal')
        require(not pin_for(name).exists(),'Stale BPF pins; inspect daemon')
        require(len(list(RUNS.iterdir())) < 16, 'Session limit reached')
        ep=endpoint(req['endpoint'])
        ip_addr,port,gateway=ep['ip'],ep['port'],req['gateway']
        check_port_reservations(ip_addr,port,gateway)
        if ipaddress.IPv4Address(ip_addr).is_loopback:
            require(listener(port),'Upstream not listening')
        require(not listener(gateway), 'Gateway port occupied')
        host_ns = os.readlink('/proc/self/ns/net')
        # Begin the session transaction before touching its namespace.
        path.mkdir(mode=0o755)
        browser_started=False
        try:
            path.chmod(0o755)
            generation=begin_unit_token(name)
            target_ns = prepare_namespace(name,mode,path)
            pin, ids = pin_programs(name,ip_addr,port)
            relay = path / 'relay'
            relay.mkdir(mode=0o700)
            os.chown(relay, self.uid, self.gid)
            sock = relay / 'singbox.sock'
            config = gateway_config(ep,gateway,req['dns'],req['ip_mode'],udp)
            config_path = path / 'gateway.json'
            config_path.write_text(json.dumps(config))
            config_path.chmod(0o600)
            gate = path / 'verified'
            binary = CANDIDATE if trial else BIN
            require(binary.is_file() and not binary.is_symlink(), 'Dedicated sing-box missing')
            # User executable is only executed after systemd drops privileges.
            allowed='127.0.0.1/32' + (' '+ip_addr+'/32' if ip_addr!='127.0.0.1' else '')
            props = ['IPAddressDeny=any', 'IPAddressAllow='+allowed, 'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK', 'LimitCORE=0', 'LoadCredential=gateway.json:'+str(config_path)]
            props += ['BPFProgram=' + hook + ':' + str(pin / prog) for hook, prog in [('connect4','cf_connect4'),('connect6','cf_connect6'),('sendmsg4','cf_sendmsg4'),('sendmsg6','cf_sendmsg6')]]
            tick=startup_phase(name, 'prepare', tick)
            self.run_unit(name, 'dns', props, ['/usr/bin/python3', '-I', '-u', LIB/'start-gateway.py', gate, binary, ip_addr, port])
            output = verify(name, ids)
            verify_process(name, self.uid, host_ns, self.home, self.project, self.launch_regions[name])
            gate.touch(mode=0o644)
            gate.chmod(0o644)
            self.wait(name, 'dns', lambda: gateway_ready(name,gateway),seconds=30)
            verify_process(name, self.uid, host_ns, self.home, self.project, self.launch_regions[name])
            config_path.unlink()  # systemd holds its read-only credential copy
            tick=startup_phase(name, 'gateway-ready', tick)
            self.run_unit(name, 'relay-host', ['IPAddressDeny=any','IPAddressAllow=127.0.0.1/32','RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK'], ['/usr/bin/socat',f'UNIX-LISTEN:{sock},fork,mode=0600',f'TCP4:127.0.0.1:{gateway}'])
            self.wait(name, 'relay-host', sock.is_socket)
            netprop = 'NetworkNamespacePath=/run/netns/' + ns(name)
            self.run_unit(name, 'relay-netns', [netprop], ['/usr/bin/socat','TCP4-LISTEN:1080,bind=127.0.0.1,reuseaddr,fork',f'UNIX-CONNECT:{sock}'])
            self.wait(name, 'relay-netns', lambda: bool(cmd('ip','netns','exec',ns(name),'/usr/bin/ss','-H','-ltn','sport = :1080').stdout.strip()))
            tick=startup_phase(name, 'relays-ready', tick)
            ip = external_ip(name,self.uid,self.gid,required=mode=='tun')
            tick=startup_phase(name, 'initial-socks-ip', tick)
            session={'upstream':port,'upstream_ip':ip_addr,'protocol':ep['kind'],'gateway':gateway,
                     'external_ip_at_start':ip,'external_ip_status':'available' if ip else 'unavailable',
                     'dns':req['dns'],'ip_mode':req['ip_mode']}
            if mode=='tun':
                session['network_mode']='tun'
            if udp!='off':session['udp_mode']=udp
            (path/'session.json').write_text(json.dumps(session))
            if mode=='tun':
                self.start_tun(name,session,target_ns,binary)
                if udp!='off':
                    require(session.get('udp_verified_at_start') is True,'Missing UDP startup proof')
                    (path/'session.json').write_text(json.dumps(session))
            for part in BASE_NETWORK+(('tun',) if mode=='tun' else ()):
                require(state(name, part)['ActiveState'] == 'active', 'Network service lost: ' + part)
            if trial:
                self.stop_network(name)
                require(not pids(name), 'Trial namespace still has processes')
                self.remove_run(name)
                require(binary_hash(CANDIDATE)==trial_hash, 'Candidate changed during trial')
                if disposable:
                    require(not pin_for(name).exists(), 'Probe BPF pins remain')
                    require(not ns_exists(name), 'Probe namespace still exists')
                proof=dict(sha256=trial_hash,authorization=authorization,profile=name,
                           external_ip=ip,network_modes=['socks','tun'],time=int(time.time()),
                           udp_mode=udp,udp_verified=session.get('udp_verified_at_start',False))
                PROOF.write_text(json.dumps(proof))
                transport='SOCKS and TUN' if udp=='off' else 'SOCKS and TUN with UoT v2'
                return f'PASS: protected candidate {transport}; all required BPF filters; EXTERNAL_IP='+ip
            runtime = f'/run/user/{self.uid}'
            env = {'HOME':self.home, 'USER':self.user, 'LOGNAME':self.user, 'LANG':'C.UTF-8', 'PATH':'/usr/local/bin:/usr/bin:/bin', 'XDG_RUNTIME_DIR':runtime,'XDG_SESSION_TYPE':'wayland','WAYLAND_DISPLAY':req['wayland'],'DBUS_SESSION_BUS_ADDRESS':'unix:path='+runtime+'/bus','CASTOM_HOST_NETNS':host_ns,'CASTOM_EXPECTED_NETNS':target_ns}
            env['CASTOM_NETWORK_MODE']=mode
            env['CASTOM_UDP_MODE']=udp
            env['CASTOM_BROWSER']=browser
            require(namespace_identity(name)==target_ns,'Namespace changed before browser launch')
            # Do not set NoNewPrivileges or remove bounding capabilities here: retain the tested Flatpak launcher behavior.
            tick=time.monotonic()
            browser_properties = [netprop,'ExitType=cgroup']
            if browser == 'librewolf':
                # systemd owns generation-scoped cleanup, including hard stops.
                browser_properties += ['RuntimeDirectory=castom-firefox-lw-'+generation,
                                       'RuntimeDirectoryMode=0700','RuntimeDirectoryPreserve=no']
                env['DBUS_SESSION_BUS_ADDRESS']='unix:path=/nonexistent/session_bus'
            self.run_unit(name, 'browser', browser_properties, self.browser_command(name), env=env, restricted=False)
            browser_started=True
            wait_browser(name,self.uid,target_ns,self.project,browser,generation)
            session.update(browser=browser,browser_verified_at_start=True)
            (path/'session.json').write_text(json.dumps(session))
            tick=startup_phase(name, 'browser-process', tick)
            if mode=='tun':self.verify_network(name,session)
            startup_phase(name, 'post-launch-audit', tick)
            startup_phase(name, 'total', started)
            return 'PASS: all six BPF filters attached\n' + output + '\nEXTERNAL_IP=' + (ip or 'unavailable') + '\n'+title+' process started.'
        except BaseException as failure:
            # Keep marker if cleanup fails, so a later reap can retry.
            try:
                if path.exists():
                    if browser_started:
                        try:stop_started_browser(name)
                        finally:self.stop_network(name)
                    else:self.stop_network(name)
                    if not browser_present(name) and not pids(name):
                        self.remove_run(name)
            except Exception as cleanup:
                raise RuntimeError(f'Startup failed: {failure}; cleanup incomplete: {cleanup}') from failure
            raise

    def automatic_probe(self, req):
        """Use a disposable controller session, never a browser profile."""
        import secrets
        all_idle()
        PROOF.unlink(missing_ok=True)
        name = 'probe-' + secrets.token_hex(6)
        require(not ns_exists(name) and not (RUNS/name).exists()
                and not pin_for(name).exists(), 'Probe identity already exists')
        require(not os.path.lexists(self.project/'data/profiles'/name),
                'Probe identity collides with profile')
        ep = endpoint(req['endpoint'])
        gateway = next((p for p in range(1101,1200)
                        if p != ep['port'] and not listener(p)), None)
        require(gateway is not None, 'No free test gateway port')
        try:
            result = self.start(name, dict(endpoint=ep, gateway=gateway,
                                dns=_dns.PRESETS['Cloudflare'], ip_mode='ipv4',
                                udp_mode=req.get('udp_mode','off')), trial=True, disposable=True)
            require(not (RUNS/name).exists() and not pids(name)
                    and not pin_for(name).exists(), 'Incomplete probe cleanup')
            require(not ns_exists(name), 'Probe namespace still exists')
            return result
        except BaseException:
            # Namespace deletion belongs exclusively to remove_run, which
            # checks the recorded identity. Never remove a new namespace
            # just because it has the disposable probe's name.
            PROOF.unlink(missing_ok=True)
            raise

    def dispatch(self, req):
        require(type(req) is dict, 'Invalid request')
        if req.get('op') != 'ping':
            require(req.get('project') == str(self.project)
                    and type(req.get('storage_layout')) is int
                    and req['storage_layout'] == 2, 'Controller project or layout mismatch')
            req = {key: value for key, value in req.items()
                   if key not in ('project', 'storage_layout')}
        op, name = validate(req)
        if op == 'ping':
            trust=json.loads(TRUST.read_text())
            require(trust['uid']==self.uid and trust['project']==str(self.project),'Runtime authorization mismatch')
            return {'version':'5.5', 'uid':self.uid, 'updates':'runtime', 'storage_layout':2, 'project':str(self.project), 'active_sha256':trust['active'], 'previous_sha256':trust['previous'], 'gateway_security':'dynamic-uid-v2','performance':'batched-status-v1','gateway_audit':'cooperative-v1','relay_logging':'warning-v1','periodic_audit_counts':dict(self.audit_counts),'network_contract':NETWORK_CONTRACT,'network_modes':['socks','tun'],'udp_contract':UDP_CONTRACT,'udp_modes':['off','uot-v2'],'browser_contract':BROWSER_CONTRACT,'browsers':list(BROWSER_TYPES)}
        if op == 'probe-auto':
            with update_lock():
                return self.automatic_probe(req)
        if op == 'idle':
            idle(name)
            reject_orphan_units(name)
            return 'PASS: idle'
        if op in ('start','probe-update'):
            with update_lock():
                return self.start(name, req, trial=(op=='probe-update'))
        if op == 'stop':
            if not (RUNS / name).is_dir():
                reject_orphan_units(name)
            self.stop_network(name)
            return 'PASS: network stopped; browser not killed'
        if op == 'session':
            return {'browser_present':browser_present(name),'managed':(RUNS/name).is_dir()}
        if op == 'status':
            path = RUNS/name
            if not path.is_dir():
                reject_orphan_units(name)
            answer = {'services':status_states(name), 'browser_present':browser_present(name), 'namespace':ns(name), 'pids':pids(name), 'managed':path.is_dir()}
            if (path/'session.json').is_file():
                answer.update(json.loads((path/'session.json').read_text()))
                if answer['services']['dns']=='active':
                    answer['bpf'], answer['gateway_uid'] = self.verify_network(name, answer)
                    if answer.get('network_mode')=='tun':
                        answer['tun_uid']=self.tun_sessions[name]['uid']
                elif answer.get('network_mode')=='tun' and answer['services']['tun']!='inactive':
                    self.stop_network(name)
                    raise ValueError('TUN gateway unavailable; network stopped')
            return answer
        if op == 'journal':
            args = ['--no-pager','-n','100','-o','cat']
            for part in PARTS:
                # Include prior fixed-name units and collected session generations.
                args += ['-u',f'castom-firefox4-{part}-{name}.service',
                         '-u',f'castom-firefox4-{part}-{name}-' + '?'*24 + '.service']
            return cmd('journalctl', *args).stdout[-45000:]
        raise AssertionError(op)


def peer_uid(conn):
    return struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]


def receive(conn):
    # A per-recv timeout alone lets a slowly fragmented request indefinitely
    # delay the cooperative network audits. Bound the entire request read.
    deadline = time.monotonic() + REQUEST_TIMEOUT
    data = b''
    while b'\n' not in data and len(data) <= 16384:
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'Request read deadline exceeded')
        conn.settimeout(remaining)
        part = conn.recv(16385-len(data))
        if not part:
            break
        data += part
    require(time.monotonic() <= deadline, 'Request read deadline exceeded')
    require(len(data) <= 16384 and data.endswith(b'\n') and data.count(b'\n') == 1, 'Invalid request framing')

    def unique_fields(pairs):
        result = {}
        for key,value in pairs:
            require(key not in result, 'Duplicate request field')
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError('Non-JSON numeric constant')

    return json.loads(data,object_pairs_hook=unique_fields,parse_constant=invalid_constant)


def handle(conn, broker):
    conn.settimeout(REQUEST_TIMEOUT)
    try:
        require(peer_uid(conn) == broker.uid, 'Unauthorized UID')
        answer = {'ok':True, 'result':broker.dispatch(receive(conn))}
    except Exception as exc:
        answer = {'ok':False,'error':str(exc)[:4000]}
    # The receive deadline can leave a small socket timeout. Give the
    # response its own bounded write timeout and escape invalid Unicode
    # rather than crashing the controller while reporting an error.
    conn.settimeout(REQUEST_TIMEOUT)
    conn.sendall((json.dumps(answer)+'\n').encode('ascii'))


def main():
    require(os.getuid() == 0, 'Root service only')
    require(LIB == CACHE / 'trusted/controller', 'Controller must run from protected runtime')
    os.umask(0o077)
    broker = Broker(json.loads(CONF.read_text()))
    require(RUNTIME.is_dir() and RUNTIME.stat().st_uid == 0 and not (RUNTIME.stat().st_mode & 0o022), 'Unsafe runtime')
    require(cmd('findmnt','-n','-o','FSTYPE','--target','/sys/fs/bpf').stdout.strip()=='bpf','bpffs not mounted')
    PINROOT.mkdir(mode=0o700,exist_ok=True)
    require(PINROOT.stat().st_uid==0 and not PINROOT.is_symlink() and not PINROOT.stat().st_mode & 0o077,'Unsafe pin root')
    RUNS.mkdir(mode=0o755, exist_ok=True)
    RUNS.chmod(0o755)
    if SOCK.exists() or SOCK.is_symlink():
        require(stat.S_ISSOCK(SOCK.lstat().st_mode), 'Unexpected control path')
        SOCK.unlink()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(SOCK))
        os.chown(SOCK,broker.uid,broker.gid)
        SOCK.chmod(0o600)
        server.listen(8)
        server.settimeout(2)
        print(f'Controller ready for UID={broker.uid}',flush=True)
        while True:
            broker.maintenance()
            try:
                conn,_ = server.accept()
            except socket.timeout:
                continue
            with conn:
                try:
                    handle(conn,broker)
                except OSError as exc:
                    print('Client disconnected:',exc,flush=True)


if __name__ == '__main__':
    if len(sys.argv)==3 and sys.argv[1] in ('--tun-readiness','--tun-readiness-initial','--tun-udp-readiness'):
        raise SystemExit(tun_readiness_main(sys.argv[2],initial=sys.argv[1]=='--tun-readiness-initial',udp=sys.argv[1]=='--tun-udp-readiness'))
    else:
        require(len(sys.argv)==1,'Unexpected controller arguments')
        main()
