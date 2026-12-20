"""Recheck two running TUN profiles using the installed unprivileged probes."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'payload/app/core'))
from network_mode import check_active_status

CONTROLLER = '/var/cache/castom-firefoxd/trusted/controller/daemon.py'
HOOKS = {'cf_connect4', 'cf_connect6', 'cf_sendmsg4', 'cf_sendmsg6'}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def read_json(label, *args):
    # Keep raw status, addresses and curl error details out of shared reports.
    try:
        proc = subprocess.run(args, capture_output=True, timeout=40, check=True)
        return json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f'{label} failed ({type(exc).__name__})') from None


def snapshot(cli, name, udp):
    status = read_json(name + ' status', cli, 'status', name)
    check_active_status({'network_mode': 'tun', 'udp_mode': udp}, status)
    ns = 'castom-firefox4-' + name
    require(status.get('namespace') == ns, name + ' namespace mismatch')
    require(HOOKS <= set(status.get('bpf', '').split()), name + ' missing BPF hooks')
    gateway, worker = status.get('gateway_uid'), status.get('tun_uid')
    require(all(type(uid) is int and uid > 0 for uid in (gateway, worker))
            and gateway != worker, name + ' invalid gateway/worker UIDs')
    return ns, namespace_id(ns, name), gateway, worker


def namespace_id(ns, name):
    # The controller's namespace directory may be accessible only to root.
    inode = read_json(name + ' namespace identity', '/usr/bin/sudo', '-n', '/usr/bin/stat',
                      '--dereference', '--format=%i', '--', '/run/netns/' + ns)
    require(type(inode) is int and inode > 0, name + ' invalid namespace inode')
    net = f'net:[{inode}]'
    require(net != os.readlink('/proc/self/ns/net'), name + ' uses caller namespace')
    return net


def run_in_namespace(session, *args):
    ns, net, _, _ = session
    return read_json(ns + ' ' + str(args[-1]), '/usr/bin/sudo', '-n', '/usr/bin/ip',
                     'netns', 'exec', ns, '/usr/bin/setpriv',
                     f'--reuid={os.getuid()}', f'--regid={os.getgid()}', '--clear-groups',
                     '--inh-caps=-all', '--ambient-caps=-all', '--bounding-set=-all',
                     '--no-new-privs', '/usr/bin/python3', '-I', '-B', *args, net)


def probe(session, option):
    return run_in_namespace(session, CONTROLLER, option)


def check_https(name, session):
    pair = probe(session, '--tun-readiness')
    require(type(pair) is dict and set(pair) == {'socks', 'tun'}
            and type(pair['tun']) is str and pair['socks'] == pair['tun'],
            name + ' SOCKS/TUN HTTPS mismatch')
    try:
        ipaddress.IPv4Address(pair['tun'])
    except ValueError:
        raise RuntimeError(name + ' invalid HTTPS IPv4') from None
    print(f'PASS: {name} protected DNS and matching SOCKS/TUN HTTPS', flush=True)
    return pair['tun']


def check(cli, udp, control):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Run as the desktop user after sudo -v')
    require(udp != control and all(re.fullmatch('[a-z][a-z0-9-]{0,19}', name)
                                   for name in (udp, control)), 'Expected two distinct profile names')
    profiles = [(udp, 'uot-v2'), (control, 'off')]
    sessions = [snapshot(cli, *profile) for profile in profiles]
    require(sessions[0][1] != sessions[1][1], 'Profiles share a network namespace')
    for (name, mode), session in zip(profiles, sessions):
        exit_ip = check_https(name, session)
        if mode == 'uot-v2':
            reply = probe(session, '--tun-udp-readiness')
            require(reply == {'stun': [exit_ip] * 2}, name + ' STUN/HTTPS mismatch')
            print(f'PASS: {name} two STUN replies match current HTTPS', flush=True)
    require(sessions == [snapshot(cli, *profile) for profile in profiles],
            'Managed session changed during checks')
    print('PASS: both managed profiles remain active with separate namespaces and BPF hooks')
    return sessions


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    args = parser.parse_args()
    try:
        check(args.project.resolve() / 'castom-firefox', args.udp_profile, args.tcp_profile)
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f'FAIL: {error}')
