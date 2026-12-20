"""Disposable UDP/UoT lab: three isolated namespaces, no host IP egress."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

# Reuse the exact disposable TUN address and route validation.
import lab_policy as udp_policy
import importlib.util
spec = importlib.util.spec_from_file_location('tun_topology', Path(__file__).resolve().parents[1] / 'tun/policy.py')
tun_topology = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tun_topology)

BIN = Path('/var/cache/castom-firefoxd/trusted/bin/sing-box')
IP = '/usr/bin/ip'
SUDO = '/usr/bin/sudo'
SYSTEMCTL = '/usr/bin/systemctl'
PACKET = Path(__file__).resolve().with_name('packet.py')
ROLES = ('client', 'gateway', 'receiver')
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, root=False, check=True, timeout=30):
    return subprocess.run(([SUDO, '-n'] if root else []) + list(map(str, args)),
                          check=check, timeout=timeout, text=True, env=ENV,
                          stdin=subprocess.DEVNULL, capture_output=True)


def output(*args, **kwargs):
    return run(*args, **kwargs).stdout.strip()


def unit_state(unit):
    reply = run(SYSTEMCTL, 'show', '-p', 'LoadState', '-p', 'ActiveState',
                '-p', 'MainPID', unit, check=False, timeout=5)
    info = dict(line.split('=', 1) for line in reply.stdout.splitlines() if '=' in line)
    require('ActiveState' in info and 'MainPID' in info and
            (reply.returncode == 0 or info.get('LoadState') == 'not-found'),
            'Cannot inspect lab service: ' + unit)
    if info['ActiveState'] in ('inactive', 'failed'):
        require(info['MainPID'] == '0', 'Lab service still has a process')
    return info['ActiveState']


def wait(predicate, seconds=15):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(.15)
    raise ValueError('Lab worker readiness timeout')


def verified_binary(project):
    ping = json.loads(output(project / 'castom-firefox', 'ping'))
    require(ping.get('project') == str(project) and ping.get('uid') == os.getuid(),
            'Unexpected installed controller identity')
    st = BIN.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
            and BIN.resolve() == BIN, 'Unsafe managed binary')
    with BIN.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    require(digest == ping['active_sha256'], 'Managed sing-box hash mismatch')
    return digest


class Lab:
    def __init__(self):
        self.prefix = 'cf-udp-' + secrets.token_hex(6)
        self.names = {role: self.prefix + '-' + role for role in ROLES}
        self.root = Path('/run') / self.prefix
        self.relay_dir = self.root / 'relay'
        self.created = {}
        self.units = []
        self.root_created = False
        self.configs = {}
        self.host_net = os.readlink('/proc/self/ns/net')

    def make_namespace(self, role):
        ns = self.names[role]
        run(IP, 'netns', 'add', ns, root=True)
        self.created[role] = None
        identity = output(IP, 'netns', 'exec', ns, '/usr/bin/readlink',
                          '/proc/self/ns/net', root=True)
        require(re.fullmatch(r'net:\[[0-9]+\]', identity) and
                identity != self.host_net and identity not in self.created.values(),
                'Invalid lab namespace identity')
        self.created[role] = identity
        run(IP, '-n', ns, 'link', 'set', 'lo', 'up', root=True)
        self.topology(role)

    def topology(self, role, tun=False):
        ns = self.names[role]
        identity = output(IP, 'netns', 'exec', ns, '/usr/bin/readlink',
                          '/proc/self/ns/net', root=True)
        require(identity == self.created[role] and identity != self.host_net,
                'Lab namespace identity changed')
        links = json.loads(output(IP, '-j', '-n', ns, 'addr', 'show', root=True))
        if tun:
            require(role == 'client', 'Only client may own TUN')
            tun_topology.check_links(links, ready=True, mode='dual')
        else:
            require({x['ifname'] for x in links} == {'lo'}, 'Unexpected lab interface')
        routes = [json.loads(output(IP, '-j', af, '-n', ns, 'route', 'show', 'default',
                                   root=True)) for af in ('-4', '-6')]
        if tun:
            tun_topology.check_routes(*routes, 'dual')
        else:
            require(routes == [[], []], 'Unexpected lab default route')

    def service(self, role, label, argv, *, tun=False, allow_receiver=False, relay=False,
                credentials=()):
        require(not tun or (role == 'client' and not relay), 'TUN capabilities belong only to client')
        ns = self.names[role]
        name = self.prefix + '-' + label + '.service'
        require(unit_state(name) == 'inactive', 'Lab unit already active')
        allowed = '127.0.0.1/32'
        if allow_receiver:
            require(role == 'receiver', 'Real UDP allowed only in receiver namespace')
            allowed += ' ' + ' '.join(udp_policy.TARGET_CIDRS)
        caps = 'CAP_NET_ADMIN' if tun else ''
        props = [
            'Type=exec', f'User={os.getuid()}', f'Group={os.getgid()}',
            'UMask=0077', 'NoNewPrivileges=yes', 'KillMode=control-group',
            'TimeoutStopSec=5s', 'RuntimeMaxSec=180s',
            'CapabilityBoundingSet='+caps, 'AmbientCapabilities='+caps,
            'RestrictNamespaces=yes', 'ProtectSystem=strict', 'ProtectHome=yes',
            'PrivateTmp=yes', 'ProtectControlGroups=yes', 'ProtectKernelTunables=yes',
            'ProtectKernelModules=yes', 'ProtectKernelLogs=yes', 'LimitCORE=0',
            'MemoryMax=512M', 'TasksMax=64',
            'InaccessiblePaths=-/mnt/home /run/castom-firefoxd /run/user',
            'IPAddressDeny=any', 'IPAddressAllow='+allowed,
            'RestrictAddressFamilies='+('AF_UNIX AF_INET AF_NETLINK' if relay
                                        else 'AF_INET AF_INET6 AF_NETLINK'),
            'NetworkNamespacePath=/run/netns/'+ns,
        ]
        if relay:
            props.append('ReadWritePaths='+str(self.relay_dir))
        if tun:
            props += ['DevicePolicy=closed', 'DeviceAllow=/dev/net/tun rw']
        else:
            props += ['PrivateDevices=yes']
        props += ['LoadCredential='+key+':'+str(path) for key, path in credentials]
        self.units.append(name)
        run('/usr/bin/systemd-run', '--unit='+name, '--collect', '--expand-environment=no',
            *['--property='+p for p in props], '--', *argv, root=True)
        wait(lambda: unit_state(name) == 'active')
        self.verify_process(role, name, tun)
        return name

    def verify_process(self, role, name, tun=False):
        pid = output(SYSTEMCTL, 'show', '-p', 'MainPID', '--value', name)
        require(pid.isdecimal() and int(pid)>0, 'Missing lab worker PID')
        proc = '/proc/'+pid
        require(output('/usr/bin/readlink', proc+'/ns/net', root=True)==self.created[role],
                'Lab worker outside intended namespace')
        info = dict(line.split(':',1) for line in output('/usr/bin/cat', proc+'/status',
                                                        root=True).splitlines() if ':' in line)
        cap = 1 << 12 if tun else 0
        require(set(map(int, info['Uid'].split()))=={os.getuid()} and
                int(info['CapEff'],16)==cap and int(info['CapBnd'],16)==cap and
                info['NoNewPrivs'].strip()=='1', 'Unexpected lab worker privileges')

    def proxy(self, role, *, native_tail=False, label=None):
        label = label or role
        name = self.prefix+'-'+label+'.service'
        namespace_role = 'receiver' if role == 'native' else role
        real_udp = role == 'native' or (role == 'receiver' and not native_tail)
        return self.service(namespace_role, label, [BIN, 'run', '-c', '/run/credentials/'+name+'/config.json'],
                            tun=role=='client', allow_receiver=real_udp,
                            credentials=(('config.json',self.configs[role]),))

    def listener(self, role, port, udp=False):
        return bool(output(IP, 'netns', 'exec', self.names[role], '/usr/bin/ss',
                           '-H', '-lun' if udp else '-ltn', 'sport = :'+str(port), root=True))

    def bridge(self, source, target, label, fresh=False):
        sock = self.relay_dir / (label+'.sock')
        if not fresh:
            self.service(target, label+'-unix',
                         ['/usr/bin/socat', 'UNIX-LISTEN:'+str(sock)+',fork,mode=0600',
                          'TCP4:127.0.0.1:'+str(udp_policy.IN_PORT)], relay=True)
            wait(sock.is_socket)
        name = self.service(source, label+('-retry' if fresh else '-tcp'),
                            ['/usr/bin/socat', 'TCP4-LISTEN:'+str(udp_policy.OUT_PORT)+
                             ',bind=127.0.0.1,reuseaddr,fork', 'UNIX-CONNECT:'+str(sock)], relay=True)
        wait(lambda: self.listener(source, udp_policy.OUT_PORT))
        return name

    def packet(self, role, operation, target, port):
        ns = self.names[role]
        return run(IP, 'netns', 'exec', ns, '/usr/bin/setpriv',
                   '--reuid='+str(os.getuid()), '--regid='+str(os.getgid()), '--clear-groups',
                   '--inh-caps=-all', '--ambient-caps=-all', '--bounding-set=-all',
                   '--no-new-privs', '/usr/bin/python3', '-I', '-B', PACKET,
                   self.created[role], operation, target, port, root=True, check=False, timeout=15)

    def expect(self, role, operation, target, port, attempts=1):
        for i in range(attempts):
            reply = self.packet(role, operation, target, port)
            if reply.returncode == 0:
                return
            if reply.returncode != 2 or operation != 'reply' or i+1 == attempts:
                raise ValueError('UDP '+operation+' failed for '+target+': '+reply.stderr.strip())
            print(f'RETRY: UDP data plane not ready ({i+1}/{attempts})', flush=True)
            time.sleep(1)

    def stop(self, unit):
        if unit_state(unit) not in ('inactive', 'failed'):
            run(SYSTEMCTL, 'stop', unit, root=True, timeout=20)
        require(unit_state(unit) in ('inactive', 'failed'), 'Lab unit did not stop')

    def cleanup(self):
        errors = []
        for unit in reversed(self.units):
            try:
                self.stop(unit)
            except Exception as exc:
                errors.append(str(exc))
        for role, identity in reversed(list(self.created.items())):
            ns = self.names[role]
            try:
                require(identity is not None and
                        output(IP, 'netns', 'exec', ns, '/usr/bin/readlink',
                               '/proc/self/ns/net', root=True)==identity, 'Namespace identity not verified')
                require(not output(IP, 'netns', 'pids', ns, root=True), 'Lab namespace still occupied')
                run(IP, 'netns', 'delete', ns, root=True)
                # The namespace directory can be inaccessible to the desktop user.
                run('/usr/bin/test', '!', '-e', '/run/netns/'+ns, root=True)
            except Exception as exc:
                errors.append(str(exc))
        if self.root_created and not errors:
            # Remove exact known root-owned lab tree, never managed runtime.
            run('/usr/bin/rm', '-rf', '--', self.root, root=True)
            require(not self.root.exists(), 'Lab temporary directory not removed')
        require(not errors, 'Cleanup incomplete: '+'; '.join(errors))
        print('PASS: all disposable services, namespaces and credentials removed', flush=True)


def check_original(project, profile, expected=None):
    if profile is None:
        return None
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,19}', profile) and profile != 'test',
            'Invalid managed profile name')
    state = json.loads(output(project/'castom-firefox', 'status', profile, timeout=150))
    require(state.get('namespace') == 'castom-firefox4-'+profile and
            state.get('managed') is True and state.get('browser_present') is True and
            state.get('network_mode') == 'tun' and state.get('bpf') and
            all(state.get('services', {}).get(p) == 'active'
                for p in ('dns','relay-host','relay-netns','tun','browser')),
            'Selected managed TUN profile is not fully active')
    identity = (state.get('gateway_uid'),state.get('tun_uid'))
    require(all(type(uid) is int and uid > 0 for uid in identity) and
            identity[0] != identity[1] and (expected is None or identity == expected),
            'Managed worker identity changed')
    return identity


def live(project, *, native_tail=False, profile=None):
    require(os.getuid()!=0, 'Run as desktop user')
    digest = verified_binary(project)
    original = check_original(project, profile)
    if original is not None:
        print('PASS: existing managed TUN profile active before lab', flush=True)
    lab = Lab()
    print('Disposable UDP lab:', lab.prefix, flush=True)
    subprocess.run([SUDO,'-v'], check=True)
    with tempfile.TemporaryDirectory(prefix='cf-udp-config-') as tmp:
        tmp = Path(tmp)
        for role in ROLES + (('native',) if native_tail else ()):
            path = tmp/(role+'.json')
            path.write_text(json.dumps(udp_policy.config(role,native_tail=native_tail)))
            path.chmod(0o600)
            run(BIN, 'check', '-c', path)
            lab.configs[role] = path
        echo = tmp/'packet.py'
        echo.write_bytes(PACKET.read_bytes()); echo.chmod(0o600)
        try:
            run('/usr/bin/mkdir','-m','0755',lab.root,root=True)
            lab.root_created=True
            run('/usr/bin/install','-d','-m','0700','-o',str(os.getuid()),'-g',str(os.getgid()),
                lab.relay_dir,root=True)
            for role in ROLES:
                lab.make_namespace(role)
            for cidr in udp_policy.TARGET_CIDRS:
                flags = ['nodad'] if ':' in cidr else []
                run(IP, '-n', lab.names['receiver'], 'addr', 'add', cidr, 'dev', 'lo', *flags, root=True)
            echo_unit = lab.prefix+'-echo.service'
            lab.service('receiver','echo',['/usr/bin/python3','-I','-B',
                         '/run/credentials/'+echo_unit+'/packet.py',lab.created['receiver'],'serve'],
                        allow_receiver=True,credentials=(('packet.py',echo),))
            wait(lambda: lab.listener('receiver',udp_policy.ECHO_PORT,udp=True))
            for target in udp_policy.TARGETS:
                for port in (udp_policy.ECHO_PORT,udp_policy.DENIED_PORT):
                    lab.expect('receiver','reply',target,port,attempts=4)
            print('PASS: controlled IPv4/IPv6 receivers and negative-control port verified',flush=True)
            native = None
            if native_tail:
                native = lab.proxy('native',native_tail=True)
                wait(lambda: lab.listener('receiver',udp_policy.NATIVE_PORT))
                print('PASS: isolated native SOCKS5 peer ready',flush=True)
            lab.proxy('receiver',native_tail=native_tail)
            wait(lambda: lab.listener('receiver',udp_policy.IN_PORT))
            outbound = lab.bridge('gateway','receiver','upstream')
            lab.proxy('gateway')
            wait(lambda: lab.listener('gateway',udp_policy.IN_PORT))
            lab.bridge('client','gateway','interior')
            tun = lab.proxy('client')
            def tun_link():
                require(unit_state(tun)=='active','Lab TUN worker exited')
                links=json.loads(output(IP,'-j','-n',lab.names['client'],'addr','show',root=True))
                try: tun_topology.check_links(links,ready=True,mode='dual')
                except ValueError: return False
                return True
            wait(tun_link,20)
            for af in ('-4','-6'):
                run(IP,af,'-n',lab.names['client'],'route','add','default','dev',udp_policy.TUN,root=True)
            for role in ROLES:
                lab.topology(role,tun=role=='client')
            print('PASS: three isolated namespaces; only client has TUN default routes',flush=True)
            for target in udp_policy.TARGETS:
                lab.expect('client','reply',target,udp_policy.ECHO_PORT,attempts=4)
                print('PASS: two UDP datagrams round-trip through both UoT hops'+
                      (' and native SOCKS5 tail: ' if native_tail else ': ')+target,flush=True)
            lab.expect('client','blocked',udp_policy.TARGETS[0],udp_policy.DENIED_PORT)
            print('PASS: wrong UDP destination port rejected although receiver is listening',flush=True)
            lab.stop(outbound)
            require(not lab.listener('gateway',udp_policy.OUT_PORT),'Stopped bridge still listening')
            lab.topology('client',tun=True)
            for target in udp_policy.TARGETS:
                lab.expect('receiver','reply',target,udp_policy.ECHO_PORT)
                lab.expect('client','blocked',target,udp_policy.ECHO_PORT)
            print('PASS: IPv4/IPv6 UDP blocked when upstream TCP bridge stops',flush=True)
            lab.bridge('gateway','receiver','upstream',fresh=True)
            for target in udp_policy.TARGETS:
                lab.expect('client','reply',target,udp_policy.ECHO_PORT,attempts=4)
            print('PASS: UDP recovered through restored bridge',flush=True)
            if native_tail:
                lab.stop(native)
                require(not lab.listener('receiver',udp_policy.NATIVE_PORT),
                        'Stopped native SOCKS5 peer still listening')
                lab.topology('client',tun=True)
                for target in udp_policy.TARGETS:
                    lab.expect('receiver','reply',target,udp_policy.ECHO_PORT)
                    lab.expect('client','blocked',target,udp_policy.ECHO_PORT)
                print('PASS: UDP blocked when native SOCKS5 peer stops',flush=True)
                lab.proxy('native',native_tail=True,label='native-retry')
                wait(lambda: lab.listener('receiver',udp_policy.NATIVE_PORT))
                for target in udp_policy.TARGETS:
                    lab.expect('client','reply',target,udp_policy.ECHO_PORT,attempts=4)
                print('PASS: UDP recovered through restored native SOCKS5 peer',flush=True)
            lab.stop(tun)
            lab.topology('client')
            for target in udp_policy.TARGETS:
                lab.expect('client','blocked',target,udp_policy.ECHO_PORT)
            print('PASS: IPv4/IPv6 UDP unavailable without TUN',flush=True)
        except BaseException:
            for unit in lab.units:
                logs=run('/usr/bin/journalctl','-u',unit,'-n','10','--no-pager','-o','cat',
                         root=True,check=False,timeout=10)
                print('===== '+unit+' =====\n'+logs.stdout.strip(),flush=True)
            raise
        finally:
            lab.cleanup()
    require(verified_binary(project)==digest,'Managed sing-box changed during lab')
    if original is not None:
        check_original(project, profile, original)
        print('PASS: original managed TUN session remains active', flush=True)
    print('PASS: same protected binary; no managed profile modified',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',type=Path,required=True)
    parser.add_argument('--native-tail',action='store_true',help='Test a native SOCKS5 adapter inside the isolated receiver')
    parser.add_argument('--profile',help='Verify an existing managed TUN profile remains active throughout the lab')
    args = parser.parse_args()
    try:
        live(args.project.resolve(strict=True),native_tail=args.native_tail,profile=args.profile)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr.strip()[-1800:], file=sys.stderr)
        raise SystemExit('ERROR: '+str(exc)) from None
