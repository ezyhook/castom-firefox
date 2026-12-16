"""Disposable Linux TUN test against an active, verified RC4 host gateway.

Run as the desktop user. The only privileged operations are explicit sudo
ip/systemctl/systemd-run commands. No managed namespace or profile is changed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time

from policy import TUN, SOCKS_PORT, config, check_links, check_routes

BIN = Path('/var/cache/castom-firefoxd/trusted/bin/sing-box')
IP = '/usr/bin/ip'
SYSTEMCTL = '/usr/bin/systemctl'
SUDO = '/usr/bin/sudo'
PROBE = Path(__file__).resolve().with_name('probe_network.py')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def cmd(*args, root=False, check=True, timeout=30):
    argv = ([SUDO, '-n'] if root else []) + [str(x) for x in args]
    return subprocess.run(argv, check=check, timeout=timeout, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def result(*args, **kwargs):
    return cmd(*args, **kwargs).stdout.strip()


def unit_state(unit):
    return result(SYSTEMCTL, 'show', '-p', 'ActiveState', '--value', unit)


def wait_for(predicate, seconds=15):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(.15)
    raise ValueError('Timed out waiting for isolated worker')


def verify_session(project, profile):
    cli = project/'castom-firefox'
    ping = json.loads(result(cli, 'ping'))
    state = json.loads(result(cli, 'status', profile))
    require(ping.get('project') == str(project) and ping.get('uid') == os.getuid(),
            'Unexpected controller identity')
    require(state.get('namespace') == 'castom-firefox4-' + profile
            and state.get('managed') is True and state.get('browser_present') is True
            and state.get('bpf') and all(state['services'].get(k) == 'active'
                                         for k in ('dns','relay-host','relay-netns','browser')),
            'Start and verify the selected RC4 profile first')
    st = BIN.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
            and BIN.resolve() == BIN, 'Unsafe managed sing-box')
    with BIN.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == ping['active_sha256'],
                'Managed sing-box hash mismatch')
    sock = Path('/run/castom-firefoxd/runs')/profile/'relay/singbox.sock'
    st = sock.lstat()
    require(stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid()
            and not st.st_mode & 0o077 and sock.resolve() == sock,
            'Unsafe managed relay socket')
    return state, sock


def run_unit(unit, ns, argv, properties):
    common = [
        f'User={os.getuid()}', f'Group={os.getgid()}',
        'Type=exec', 'KillMode=control-group', 'TimeoutStopSec=5s',
        'RuntimeMaxSec=180s', 'NoNewPrivileges=yes', 'RestrictNamespaces=yes',
        'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes',
        'InaccessiblePaths=-/mnt/home', 'MemoryMax=512M', 'TasksMax=64',
        'ProtectControlGroups=yes', 'ProtectKernelModules=yes',
        'ProtectKernelLogs=yes', 'RestrictSUIDSGID=yes',
        'LimitCORE=0', 'IPAddressDeny=any', 'IPAddressAllow=127.0.0.1/32',
        f'NetworkNamespacePath=/run/netns/{ns}',
    ]
    cmd('/usr/bin/systemd-run', f'--unit={unit}', '--collect',
        '--expand-environment=no', *['--property='+p for p in common+properties],
        '--', *argv, root=True)


def worker_pid(unit):
    return int(result(SYSTEMCTL, 'show', '-p', 'MainPID', '--value', unit))


def verify_worker(unit, ns_id, net_admin=False):
    pid = worker_pid(unit)
    require(pid > 0 and result('/usr/bin/readlink', f'/proc/{pid}/ns/net', root=True) == ns_id,
            'Worker outside disposable namespace')
    info = dict(line.split(':', 1) for line in
                result('/usr/bin/cat', f'/proc/{pid}/status', root=True).splitlines()
                if ':' in line)
    cap = (1 << 12) if net_admin else 0
    require(all(int(uid) == os.getuid() for uid in info['Uid'].split())
            and int(info['CapEff'], 16) == cap and int(info['CapBnd'], 16) == cap
            and info['NoNewPrivs'].strip() == '1', 'Unexpected worker privileges')


def probe(ns, mode, *args):
    return result(IP, 'netns', 'exec', ns, '/usr/bin/setpriv',
                  f'--reuid={os.getuid()}', f'--regid={os.getgid()}',
                  '--clear-groups', '--inh-caps=-all', '--ambient-caps=-all',
                  '--bounding-set=-all', '--no-new-privs',
                  '/usr/bin/python3', '-I', '-B', PROBE, mode, *args, root=True, timeout=30)


def default_interface_event(journal, ifindex):
    # The disposable worker has a unique unit name. Only its last monitor
    # event may establish readiness; a later loss/change invalidates it.
    events = [line for line in journal.splitlines()
              if 'network: updated default interface ' in line
              or 'network: missing default interface' in line]
    if not events:
        return None
    if not re.search(r'network: updated default interface '+re.escape(TUN)
                     +r', index '+str(ifindex)+r'(?:$|[, ])', events[-1]):
        return None
    return tuple(events)


def wait_default_interface(unit, ifindex, seconds=15, quiet=2):
    # Kernel routes can be present before sing-box's asynchronous interface
    # monitor finishes resetting network transports. Wait for its own event
    # and a quiet period before issuing the first DNS or TCP probe.
    deadline = time.monotonic() + seconds
    observed = None
    stable_since = None
    while time.monotonic() < deadline:
        require(unit_state(unit) == 'active', 'TUN worker exited: '+unit)
        journal = result('/usr/bin/journalctl', '-u', unit, '--no-pager',
                         '-o', 'cat', root=True, timeout=5)
        event = default_interface_event(journal, ifindex)
        now = time.monotonic()
        if event is None:
            observed = stable_since = None
        elif event != observed:
            observed, stable_since = event, now
        elif now - stable_since >= quiet:
            return
        time.sleep(.15)
    raise ValueError('TUN default-interface monitor did not stabilize')


def compare_paths(ns, before):
    address = probe(ns, 'dns')
    print('PASS: protected DoH returned an IPv4 destination: '+address, flush=True)
    results = {}
    for mode, label in [('socks-ip', 'SOCKS numeric destination'),
                        ('tun', 'TUN numeric destination')]:
        try:
            results[mode] = probe(ns, mode, address)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print('FAIL: '+label, flush=True)
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                print(exc.stderr.strip(), flush=True)
            else:
                print(str(exc), flush=True)
        else:
            print('PASS: '+label+' HTTPS', flush=True)
    if 'socks-ip' not in results and 'tun' not in results:
        raise ValueError('Both numeric HTTPS paths failed; TUN-specific failure not established')
    if 'socks-ip' not in results:
        raise ValueError('SOCKS numeric control failed; comparison incomplete')
    if 'tun' not in results:
        raise ValueError('Numeric SOCKS control passed but TUN HTTPS failed')
    require(results['tun'] == results['socks-ip'] == before,
            'Exit IP changed; check whether the proxy rotates')
    print('PASS: protected DoH and transparent HTTPS match both SOCKS exit IPs', flush=True)


def worker_journal(*units):
    # Only the disposable units are logged, never the existing protected gateway.
    for unit in units:
        print('========== '+unit+' journal ==========', flush=True)
        try:
            log = cmd('/usr/bin/journalctl', '-u', unit, '-n', '40', '--no-pager',
                      '-o', 'cat', root=True, check=False)
            print((log.stdout or log.stderr).strip(), flush=True)
        except (OSError, subprocess.SubprocessError) as exc:
            print('Journal unavailable: '+str(exc), flush=True)


def live(project, profile):
    require(os.getuid() != 0 and re.fullmatch(r'[a-z][a-z0-9-]{0,19}', profile),
            'Run as normal user with a valid profile name')
    state, sock = verify_session(project, profile)
    mode = state['ip_mode']
    data = config(state['dns'], mode)
    suffix = secrets.token_hex(6)
    ns = 'cf-tun-probe-' + suffix
    relay, tun = ns+'-relay.service', ns+'-worker.service'
    created = False
    print('Disposable namespace:', ns, flush=True)
    subprocess.run([SUDO, '-v'], check=True)
    with tempfile.TemporaryDirectory(prefix='cf-tun-config-') as tmp:
        path = Path(tmp)/'tun.json'
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        # Parser check as unprivileged user before creating any namespace.
        cmd(BIN, 'check', '-c', path)
        try:
            cmd(IP, 'netns', 'add', ns, root=True)
            created = True
            ns_id = result(IP, 'netns', 'exec', ns, '/usr/bin/readlink',
                           '/proc/self/ns/net', root=True)
            require(re.fullmatch(r'net:\[[0-9]+\]', ns_id)
                    and ns_id != os.readlink('/proc/self/ns/net'), 'Host namespace refused')
            check_links(json.loads(result(IP, '-j', '-n', ns, 'link', 'show', root=True)))
            cmd(IP, '-n', ns, 'link', 'set', 'lo', 'up', root=True)
            run_unit(relay, ns, [
                '/usr/bin/socat', f'TCP4-LISTEN:{SOCKS_PORT},bind=127.0.0.1,reuseaddr,fork',
                f'UNIX-CONNECT:{sock}',
            ], ['CapabilityBoundingSet=', 'RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK'])
            wait_for(lambda: bool(result(IP, 'netns', 'exec', ns, '/usr/bin/ss',
                                          '-H', '-ltn', 'sport = :1080', root=True)))
            verify_worker(relay, ns_id)
            before = probe(ns, 'socks')
            print('PASS: existing protected gateway reached from disposable loopback', flush=True)
            run_unit(tun, ns, [BIN, 'run', '-c', f'/run/credentials/{tun}/tun.json'], [
                'CapabilityBoundingSet=CAP_NET_ADMIN', 'AmbientCapabilities=CAP_NET_ADMIN',
                'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK',
                'DevicePolicy=closed', 'DeviceAllow=/dev/net/tun rw',
                'ProtectKernelTunables=yes', f'LoadCredential=tun.json:{path}',
            ])
            def ready():
                require(unit_state(tun) == 'active', 'TUN worker exited: '+tun)
                links = json.loads(result(IP, '-j', '-n', ns, 'addr', 'show', root=True))
                try:
                    check_links(links, ready=True, mode=mode)
                except ValueError:
                    return False
                return True
            wait_for(ready, 20)
            verify_worker(tun, ns_id, net_admin=True)
            for family in ['-4'] + (['-6'] if mode == 'dual' else []):
                cmd(IP, family, '-n', ns, 'route', 'add', 'default', 'dev', TUN, root=True)
            routes = [json.loads(result(IP, '-j', family, '-n', ns, 'route', 'show', 'default', root=True))
                      for family in ('-4', '-6')]
            check_routes(*routes, mode)
            print('PASS: lo + tun0, verified addresses and default routes', flush=True)
            failure = None
            try:
                link, = json.loads(result(IP, '-j', '-n', ns, 'link', 'show',
                                          'dev', TUN, root=True))
                ifindex = link['ifindex']
                require(type(ifindex) is int and ifindex > 0, 'Invalid TUN ifindex')
                wait_default_interface(tun, ifindex)
                # Revalidate topology and worker identity after monitor debounce.
                check_links(json.loads(result(IP, '-j', '-n', ns, 'addr', 'show',
                                              root=True)), ready=True, mode=mode)
                check_routes(*[json.loads(result(IP, '-j', family, '-n', ns,
                                                'route', 'show', 'default', root=True))
                               for family in ('-4', '-6')], mode)
                verify_worker(tun, ns_id, net_admin=True)
                print('PASS: sing-box default-interface monitor stabilized on tun0', flush=True)
                compare_paths(ns, before)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                failure = exc
                worker_journal(tun, relay)
            # Verify fail-closed even when the transparent HTTPS test fails.
            cmd(SYSTEMCTL, 'stop', tun, root=True)
            wait_for(lambda: {link['ifname'] for link in json.loads(
                result(IP, '-j', '-n', ns, 'link', 'show', root=True))} == {'lo'})
            print(probe(ns, 'blocked'), flush=True)
            verify_session(project, profile)
            print('PASS: original managed session remains active', flush=True)
            if failure is not None:
                raise failure
        finally:
            if created:
                for unit in (tun, relay):
                    cmd(SYSTEMCTL, 'stop', unit, root=True, check=False)
                for unit in (tun, relay):
                    require(unit_state(unit) in ('inactive','failed',''), 'Worker cleanup failed: '+unit)
                require(not result(IP, 'netns', 'pids', ns, root=True), 'Disposable processes remain: '+ns)
                cmd(IP, 'netns', 'delete', ns, root=True)
                print('PASS: disposable namespace removed', flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--profile', required=True)
    args = parser.parse_args()
    try:
        live(args.project.resolve(strict=True), args.profile)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr.strip())
        raise SystemExit('ERROR: '+str(exc))
