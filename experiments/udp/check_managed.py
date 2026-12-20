"""Recheck two running TUN profiles using the installed unprivileged probes."""
import argparse
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import struct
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


def stun_sample(controller, target, enabled):
    """Use separate connected sockets so a prior ICMP error cannot satisfy another trial."""
    outcomes = []
    for _ in range(2):
        token = secrets.token_bytes(12)
        request = struct.pack('!HHI12s', 1, 0, controller['STUN_COOKIE'], token)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            sock.connect((target, controller['TUN_STUN_PORT']))
            try:
                sock.sendall(request)
                packet = sock.recv(65535)
            except TimeoutError:
                outcomes.append('timeout')
            except OSError as exc:
                if exc.errno not in (errno.ECONNREFUSED, errno.EPERM, errno.EACCES):
                    raise
                outcomes.append(errno.errorcode[exc.errno])
            else:
                if not enabled:
                    return {'error': 'Unexpected UDP reply in TCP-only session'}
                outcomes.append(controller['stun_mapped_ipv4'](packet, token))
    return {'target': target, 'results': outcomes}


def sample_child(mode, target, net):
    # Use the installed controller's DNS parser and namespace/privilege checks.
    controller = runpy.run_path(CONTROLLER)
    controller['verify_probe_identity'](net)
    require({name for _, name in socket.if_nameindex()} == {'lo', 'tun0'}, 'Unexpected interfaces')
    require(mode in ('on', 'off'), 'Invalid sample mode')
    if target == 'resolve':
        require(mode == 'on', 'Resolve only in the enabled profile')
        target = controller['tun_dns_address'](host=controller['TUN_STUN_HOST'])
    require(controller['public_ipv4'](ipaddress.IPv4Address(target)), 'Invalid STUN target')
    return stun_sample(controller, target, mode == 'on')


def compare_udp(udp, control, sessions, exit_ip):
    script = str(Path(__file__).resolve())
    def sample(index, mode, target):
        result = run_in_namespace(sessions[index], script, '--sample', mode, target)
        require(type(result) is dict and 'error' not in result, 'Unexpected UDP reply in TCP-only session')
        require(set(result) == {'target', 'results'} and type(result['target']) is str
                and (target == 'resolve' or result['target'] == target)
                and type(result['results']) is list and len(result['results']) == 2,
                'Invalid STUN sample')
        return result

    first = sample(0, 'on', 'resolve')
    require(first['results'] == [exit_ip] * 2, udp + ' initial STUN/HTTPS mismatch')
    target = first['target']
    denied = sample(1, 'off', target)['results']
    last = sample(0, 'on', target)
    require(last['results'] == [exit_ip] * 2, udp + ' final STUN/HTTPS mismatch')
    print(f'PASS: {udp} STUN matched HTTPS before and after the TCP-only probes', flush=True)
    require(all(code in ('ECONNREFUSED', 'EACCES', 'EPERM', 'timeout') for code in denied),
            'Unknown UDP outcome')
    print(f'{control} UDP results: {", ".join(denied)}', flush=True)
    return 'timeout' not in denied


def check(cli, udp, control, check_off=False):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Run as the desktop user after sudo -v')
    require(udp != control and all(re.fullmatch('[a-z][a-z0-9-]{0,19}', name)
                                   for name in (udp, control)), 'Expected two distinct profile names')
    profiles = [(udp, 'uot-v2'), (control, 'off')]
    sessions = [snapshot(cli, *profile) for profile in profiles]
    require(sessions[0][1] != sessions[1][1], 'Profiles share a network namespace')
    exit_ip = check_https(udp, sessions[0])
    if check_off:
        check_https(control, sessions[1])
        conclusive = compare_udp(udp, control, sessions, exit_ip)
    else:
        reply = probe(sessions[0], '--tun-udp-readiness')
        require(reply == {'stun': [exit_ip] * 2}, udp + ' STUN/HTTPS mismatch')
        print(f'PASS: {udp} two STUN replies match current HTTPS', flush=True)
    check_https(control, sessions[1])
    require(sessions == [snapshot(cli, *profile) for profile in profiles],
            'Managed session changed during checks')
    print('PASS: both managed profiles remain active with separate namespaces and BPF hooks')
    if check_off:
        if not conclusive:
            sys.exit('INCONCLUSIVE: no explicit rejection for at least one UDP probe')
        print(f'PASS: {control} two UDP probes explicitly rejected with HTTPS working')
    return sessions


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--sample':
        print(json.dumps(sample_child(*sys.argv[2:])))
        sys.exit(0)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--check-udp-off', action='store_true',
                        help='Compare STUN delivery and rejection at the same numeric target')
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    args = parser.parse_args()
    try:
        check(args.project.resolve() / 'castom-firefox', args.udp_profile, args.tcp_profile, args.check_udp_off)
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f'FAIL: {error}')
