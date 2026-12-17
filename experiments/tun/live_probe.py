"""Disposable Linux TUN test against an active, verified RC4 host gateway.

Run as the desktop user. Privileged operations use explicit sudo calls to
fixed system utilities. No managed namespace or profile is changed.
"""
import argparse
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time

from policy import TUN, SOCKS_PORT, config, check_links, check_routes
import browser
import worker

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
    response = cmd(SYSTEMCTL, 'show', '-p', 'LoadState', '-p', 'ActiveState',
                   '-p', 'MainPID', unit, check=False, timeout=5)
    info = dict(line.split('=',1) for line in response.stdout.splitlines() if '=' in line)
    require('ActiveState' in info and 'MainPID' in info
            and (response.returncode == 0 or info.get('LoadState') == 'not-found'),
            'Cannot inspect disposable unit: '+unit)
    if info.get('LoadState') == 'not-found':
        require(info['ActiveState'] == 'inactive' and info['MainPID'] == '0',
                'Inconsistent missing disposable unit: '+unit)
    if info['ActiveState'] in ('inactive','failed'):
        require(info['MainPID'] == '0', 'Disposable unit still has a main PID: '+unit)
    return info['ActiveState']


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


def run_unit(unit, ns, argv, properties, runtime_max=180):
    common = [
        f'User={os.getuid()}', f'Group={os.getgid()}',
        'Type=exec', 'KillMode=control-group', 'TimeoutStopSec=5s',
        f'RuntimeMaxSec={runtime_max}s', 'NoNewPrivileges=yes', 'RestrictNamespaces=yes',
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


def start_relay(unit, ns, sock, ns_id, runtime_max=180):
    run_unit(unit, ns, [
        '/usr/bin/socat', f'TCP4-LISTEN:{SOCKS_PORT},bind=127.0.0.1,reuseaddr,fork',
        f'UNIX-CONNECT:{sock}',
    ], ['CapabilityBoundingSet=', 'RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK'],
       runtime_max=runtime_max)
    wait_for(lambda: bool(relay_listener(ns)))
    verify_worker(unit, ns_id)


def relay_listener(ns):
    return result(IP, 'netns', 'exec', ns, '/usr/bin/ss',
                  '-H', '-ltn', 'sport = :1080', root=True)


def verify_topology(ns, tun, mode, ns_id, verify_tun=None):
    require(unit_state(tun) == 'active', 'TUN worker exited: '+tun)
    check_links(json.loads(result(IP, '-j', '-n', ns, 'addr', 'show',
                                  root=True)), ready=True, mode=mode)
    check_routes(*[json.loads(result(IP, '-j', family, '-n', ns,
                                    'route', 'show', 'default', root=True))
                   for family in ('-4', '-6')], mode)
    if verify_tun is None:
        verify_worker(tun, ns_id, net_admin=True)
    else:
        verify_tun()


def wait_data_plane(ns, tun, before, attempts=4):
    # The first exchange can race the asynchronous interface monitor. A
    # real protected DNS + HTTPS exchange, not journal parsing, is required.
    require(type(attempts) is int and 1 <= attempts <= 4, 'Invalid readiness attempts')
    for attempt in range(1, attempts+1):
        require(unit_state(tun) == 'active', 'TUN worker exited: '+tun)
        try:
            actual = probe(ns, 'ready')
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f'RETRY: TUN data plane not ready ({attempt}/{attempts})', flush=True)
            if attempt == attempts:
                if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                    print(exc.stderr.strip(), flush=True)
                raise ValueError('TUN data plane did not become ready') from exc
            time.sleep(1)
        else:
            require(actual == before, 'TUN readiness exit IP differs from SOCKS control')
            print(f'PASS: active protected DNS + HTTPS readiness ({attempt}/{attempts})', flush=True)
            return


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
    return address


def exercise_relay_fault(ns, tun, relay, recovered, sock, ns_id, mode, before, address,
                         verify_tun=None):
    # Fault injection affects only the disposable loopback relay.
    cmd(SYSTEMCTL, 'stop', relay, root=True)
    require(unit_state(relay) in ('inactive','failed','')
            and not relay_listener(ns), 'Disposable relay still listening')
    verify_topology(ns, tun, mode, ns_id, verify_tun)
    print(probe(ns, 'offline', address), flush=True)
    verify_topology(ns, tun, mode, ns_id, verify_tun)
    # Restore with a fresh unit name, then test TUN loss independently with
    # a working disposable relay.
    start_relay(recovered, ns, sock, ns_id)
    wait_data_plane(ns, tun, before)
    verify_topology(ns, tun, mode, ns_id, verify_tun)
    require(probe(ns, 'tun', address) == before,
            'Transparent HTTPS did not recover through the same exit IP')
    print('PASS: transparent HTTPS recovered after relay restoration', flush=True)


def find_browser(ns, home, ns_id):
    profile = str(home/'firefox')
    for raw in result(IP, 'netns', 'pids', ns, root=True).split():
        require(raw.isascii() and raw.isdecimal(), 'Unexpected namespace process ID')
        path = Path('/proc')/raw
        try:
            if (path/'comm').read_text().strip() not in ('firefox','firefox-bin'):
                continue
            args = (path/'cmdline').read_bytes().decode(errors='replace').split('\x00')
            if not any(flag in ('--profile','-profile') and value == profile
                       for flag,value in zip(args,args[1:])):
                continue
            info = dict(line.split(':',1) for line in
                        result('/usr/bin/cat',path/'status',root=True).splitlines()
                        if ':' in line)
            require(all(int(uid) == os.getuid() for uid in info['Uid'].split())
                    and all(int(info[field],16) == 0 for field in
                            ('CapEff','CapPrm','CapAmb'))
                    and result('/usr/bin/readlink',path/'ns/net',root=True) == ns_id,
                    'Unexpected browser privileges or namespace')
            return int(raw)
        except FileNotFoundError:
            continue
    return None


def launch_browser(unit, ns, ns_id, project, profile, home, state, audio):
    desktop = browser.profile_settings(result('/usr/bin/python3','-B',
                                       project/'app/core/profile.py','read',profile))
    env = browser.desktop_env(audio)
    store = Path(result('/usr/bin/python3','-I','-B',
                        project/'app/core/private-flatpak.py','store-path'))
    browser.private_directory(store,os.getuid())
    browser.prepare_home(home,state['dns'],state['ip_mode'],desktop[2])
    args = browser.flatpak_args(project,home,store,ns_id,
                                os.readlink('/proc/self/ns/net'),desktop,audio)
    # Use precisely the installed launcher's privilege approach: Flatpak
    # creates its own sandbox as the desktop UID, never as root. No ambient
    # capabilities are granted, and the actual Firefox PID is checked.
    props = [f'User={os.getuid()}',f'Group={os.getgid()}',
             'Type=exec','ExitType=cgroup','KillMode=control-group','UMask=0077',
             'TimeoutStopSec=10s','RuntimeMaxSec=165s','AmbientCapabilities=',
             'ProtectControlGroups=yes',
             'NetworkNamespacePath=/run/netns/'+ns]
    cmd('/usr/bin/systemd-run','--unit='+unit,'--collect','--expand-environment=no',
        *['--property='+x for x in props],
        *['--setenv='+k+'='+v for k,v in env.items()],'--',*args,root=True)
    marker = home/'.tun-preflight'
    def started():
        require(unit_state(unit) == 'active','Disposable Firefox unit exited')
        if not marker.is_file() or marker.read_text().strip() != ns_id:
            return False
        return find_browser(ns,home,ns_id) is not None
    wait_for(started,seconds=35)
    print('PASS: real Firefox process in TUN namespace; no effective privileges',flush=True)
    print('MANUAL: the new Firefox window opens '+browser.START_URL,flush=True)
    print('MANUAL: compare its IP with the original profile and open https://example.com/',flush=True)
    print(f'MANUAL: close the new window when done (maximum {browser.BROWSER_SECONDS} seconds)',flush=True)
    until = time.monotonic()+browser.BROWSER_SECONDS
    while time.monotonic() < until:
        active = unit_state(unit)
        if active == 'inactive':
            print('INFO: disposable Firefox closed',flush=True)
            return
        require(active == 'active','Disposable Firefox exited unexpectedly')
        time.sleep(1)
    print('INFO: browser test time limit reached; stopping temporary Firefox',flush=True)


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


def live(project, profile, open_browser=False, audio=False, hardened_worker=False):
    require(os.getuid() != 0 and re.fullmatch(r'[a-z][a-z0-9-]{0,19}', profile),
            'Run as normal user with a valid profile name')
    state, sock = verify_session(project, profile)
    mode = state['ip_mode']
    data = config(state['dns'], mode)
    suffix = secrets.token_hex(6)
    ns = 'cf-tun-probe-' + suffix
    relay, tun = ns+'-relay.service', ns+'-worker.service'
    recovered = ns+'-relay-recovery.service'
    browser_unit = ns+'-browser.service'
    units = ((browser_unit,) if open_browser else ()) + (tun, recovered, relay)
    browser_home = None
    runtime_max = 300 if open_browser or hardened_worker else 180
    created = False
    credential_dir = None
    verify_tun = None
    diagnostics_printed = False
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
            start_relay(relay, ns, sock, ns_id, runtime_max=runtime_max)
            before = probe(ns, 'socks')
            print('PASS: existing protected gateway reached from disposable loopback', flush=True)
            if hardened_worker:
                home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
                gateway_uid = state.get('gateway_uid')
                require(type(gateway_uid) is int and gateway_uid > 0
                        and gateway_uid != os.getuid(), 'Existing gateway UID not verified')
                gateway_unit = 'castom-firefox4-dns-'+profile+'.service'
                mask_paths = worker.masks(result(SYSTEMCTL, 'show', '-p',
                                          'InaccessiblePaths', '--value', gateway_unit),
                                          home, project)
                unit, user, properties, argv = worker.properties(ns, mask_paths, runtime_max)
                require(unit == tun, 'Unexpected worker unit name')
                for database in ('passwd', 'group'):
                    found = cmd('/usr/bin/getent', database, user, check=False)
                    require(found.returncode == 2 and not found.stdout.strip(),
                            'Disposable dynamic identity already exists or lookup failed')
                candidate_dir = Path('/run')/ns
                # mkdir (not mkdir -p) prevents accidental reuse. Ownership of
                # the directory is recorded only after successful creation.
                cmd('/usr/bin/mkdir', '-m', '0700', candidate_dir, root=True)
                credential_dir = candidate_dir
                root_config = credential_dir/'tun.json'
                config_hash = worker.digest(path)
                cmd('/usr/bin/install', '-o', 'root', '-g', 'root', '-m', '0600',
                    '--', path, root_config, root=True)
                require(result('/usr/bin/stat', '-Lc', '%u:%a', credential_dir, root=True) == '0:700'
                        and result('/usr/bin/stat', '-Lc', '%u:%a', root_config, root=True) == '0:600'
                        and result('/usr/bin/sha256sum', root_config, root=True).split()[0] == config_hash,
                        'Root-owned TUN configuration verification failed')
                host_namespaces = {kind: os.readlink('/proc/self/ns/'+kind)
                                   for kind in ('net','pid','mnt')}
                identity = None
                def verify_tun():
                    nonlocal identity
                    previous = identity
                    identity, uid = worker.verify(result, cmd, ns=ns, net_id=ns_id,
                        owner=os.getuid(), gateway_uid=gateway_uid, mask_paths=mask_paths,
                        home=home, project=project, config_hash=config_hash,
                        host_namespaces=host_namespaces, expected=previous)
                    if previous is None:
                        print('PASS: independent dynamic TUN UID '+str(uid)
                              +'; CAP_NET_ADMIN only; private namespaces; device/IP BPF filters',
                              flush=True)
                cmd('/usr/bin/systemd-run', '--unit='+unit, '--collect', '--expand-environment=no',
                    *['--property='+p for p in properties], '--', *argv, root=True)
            else:
                run_unit(tun, ns, [BIN, 'run', '-c', f'/run/credentials/{tun}/tun.json'], [
                    'CapabilityBoundingSet=CAP_NET_ADMIN', 'AmbientCapabilities=CAP_NET_ADMIN',
                    'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK',
                    'DevicePolicy=closed', 'DeviceAllow=/dev/net/tun rw',
                    'ProtectKernelTunables=yes', f'LoadCredential=tun.json:{path}',
                ], runtime_max=runtime_max)
            def ready():
                require(unit_state(tun) == 'active', 'TUN worker exited: '+tun)
                links = json.loads(result(IP, '-j', '-n', ns, 'addr', 'show', root=True))
                try:
                    check_links(links, ready=True, mode=mode)
                except ValueError:
                    return False
                return True
            wait_for(ready, 20)
            if verify_tun is None:
                verify_worker(tun, ns_id, net_admin=True)
            else:
                verify_tun()
            for family in ['-4'] + (['-6'] if mode == 'dual' else []):
                cmd(IP, family, '-n', ns, 'route', 'add', 'default', 'dev', TUN, root=True)
            routes = [json.loads(result(IP, '-j', family, '-n', ns, 'route', 'show', 'default', root=True))
                      for family in ('-4', '-6')]
            check_routes(*routes, mode)
            print('PASS: lo + tun0, verified addresses and default routes', flush=True)
            failure = None
            try:
                verify_topology(ns, tun, mode, ns_id, verify_tun)
                wait_data_plane(ns, tun, before)
                verify_topology(ns, tun, mode, ns_id, verify_tun)
                address = compare_paths(ns, before)
                if open_browser:
                    # Reuse the already verified path, not the live profile HOME.
                    cache = browser.private_directory(project/'data/cache',os.getuid())
                    browser_home = Path(tempfile.mkdtemp(prefix='cf-tun-browser-',dir=cache))
                    print('Temporary browser home:',browser_home,flush=True)
                    subprocess.run([SUDO,'-v'],check=True)
                    try:
                        launch_browser(browser_unit,ns,ns_id,project,profile,
                                       browser_home,state,audio)
                    finally:
                        cmd(SYSTEMCTL,'stop',browser_unit,root=True,check=False)
                        require(unit_state(browser_unit) in ('inactive','failed',''),
                                'Disposable Firefox cleanup failed')
                else:
                    exercise_relay_fault(ns, tun, relay, recovered, sock, ns_id,
                                         mode, before, address, verify_tun)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                failure = exc
                worker_journal(*units)
                diagnostics_printed = True
            # Verify fail-closed even when the transparent HTTPS test fails.
            cmd(SYSTEMCTL, 'stop', tun, root=True)
            wait_for(lambda: {link['ifname'] for link in json.loads(
                result(IP, '-j', '-n', ns, 'link', 'show', root=True))} == {'lo'})
            print(probe(ns, 'blocked'), flush=True)
            verify_session(project, profile)
            print('PASS: original managed session remains active', flush=True)
            if failure is not None:
                raise failure
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            if created and hardened_worker and not diagnostics_printed:
                worker_journal(*units)
            raise
        finally:
            if created:
                for unit in units:
                    cmd(SYSTEMCTL, 'stop', unit, root=True, check=False)
                for unit in units:
                    require(unit_state(unit) in ('inactive','failed',''), 'Worker cleanup failed: '+unit)
                require(not result(IP, 'netns', 'pids', ns, root=True), 'Disposable processes remain: '+ns)
                cmd(IP, 'netns', 'delete', ns, root=True)
                print('PASS: disposable namespace removed', flush=True)
                if credential_dir is not None:
                    cmd('/usr/bin/rm', '-f', '--', credential_dir/'tun.json', root=True)
                    cmd('/usr/bin/rmdir', '--', credential_dir, root=True)
                    print('PASS: temporary root-owned TUN configuration removed', flush=True)
                if browser_home is not None:
                    browser.private_directory(browser_home,os.getuid())
                    require(shutil.rmtree.avoids_symlink_attacks,'Safe temporary home cleanup unavailable')
                    shutil.rmtree(browser_home)
                    print('PASS: temporary Firefox home removed',flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--hardened-worker',action='store_true',help='use independent dynamic UID and verify worker isolation')
    parser.add_argument('--browser',action='store_true',help='launch disposable Firefox in tested TUN')
    parser.add_argument('--browser-audio',action='store_true',help='explicitly allow host audio (including recording) for the temporary Firefox')
    args = parser.parse_args()
    try:
        require(not args.browser_audio or args.browser,'--browser-audio requires --browser')
        live(args.project.resolve(strict=True), args.profile,args.browser,args.browser_audio,
             args.hardened_worker)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr.strip())
        raise SystemExit('ERROR: '+str(exc))
