"""Locate a missing HTTP/3 reply using the protected DoH3 transport."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.udp import check_managed as live
from experiments.udp import check_quic as quic

HOST = 'api.ipify.org'
RESOLVER_TAG = 'probe-h3'
RELAY_TAG = 'protected-relay'
DNS = quic.DNS
LOOKUP = rb'lookup (?:domain|failed for|succeed for) api\.ipify\.org(?:\.|\b)'
SUCCESS = rb'lookup succeed for api\.ipify\.org\.?:'
UOT_DIAL = b'outbound UoT connect packet connection to 1.1.1.1:443'
NETWORK_ERRORS = (b'connection refused', b'no recent network activity', b'i/o timeout',
                  b'network is unreachable', b'host is unreachable', b'context deadline exceeded')


def config(path):
    live.require(path in ('tun', 'relay'), 'Unknown DoH3 path')
    server = {'type': 'h3', 'tag': RESOLVER_TAG, 'server': DNS['ip'],
              'server_port': DNS['port'], 'path': DNS['path'],
              'tls': {'enabled': True, 'server_name': DNS['host'], 'insecure': False}}
    outbounds = [{'type': 'direct', 'tag': 'probe',
                  'domain_resolver': {'server': RESOLVER_TAG, 'strategy': 'ipv4_only',
                                      'disable_cache': True}}]
    if path == 'relay':
        server['detour'] = RELAY_TAG
        outbounds.append({'type': 'socks', 'tag': RELAY_TAG, 'server': '127.0.0.1',
                          'server_port': 1080, 'version': '5',
                          'udp_over_tcp': {'enabled': True, 'version': 2}})
    # The HTTPS fetch triggers a fresh lookup via the single H3 resolver.
    # No inbounds, system DNS, persistent cache, or fallback DNS server.
    return {'log': {'level': 'debug'},
            'dns': {'servers': [server], 'final': RESOLVER_TAG,
                    'strategy': 'ipv4_only', 'timeout': '12s', 'disable_cache': True},
            'outbounds': outbounds,
            'route': {'final': 'probe', 'default_domain_resolver': RESOLVER_TAG}}


def result(outcome, ip=None):
    return {'outcome': outcome, 'ip': ip}


def classify(path, code, stdout, stderr, timed_out=False):
    stdout, stderr = stdout or b'', stderr or b''
    lookup = re.search(LOOKUP, stderr) is not None
    succeeded = re.search(SUCCESS, stderr) is not None
    relay_attempt = path == 'tun' or UOT_DIAL in stderr
    if succeeded or stdout or code == 0:
        if succeeded and relay_attempt and code == 0 and not timed_out:
            try:
                address = ipaddress.IPv4Address(stdout.strip().decode('ascii'))
                if address.is_global:
                    return result('h3', str(address))
            except (UnicodeError, ValueError):
                pass
        # A successful DNS lookup is evidence even if the following HTTPS
        # request fails. Do not treat it as a TCP-only negative sample.
        return result('dns-or-fetch-response')
    if b'x509:' in stderr.lower() or b'certificate verify' in stderr.lower():
        return result('tls-error')
    if not lookup or not relay_attempt:
        return result('no-confirmed-attempt')
    if timed_out or any(item in stderr.lower() for item in NETWORK_ERRORS):
        return result('no-dns-response')
    return result('other-error')


def route_info():
    route = live.read_json('Resolver UDP route', '/usr/bin/ip', '-j', '-4', 'route',
                           'get', DNS['ip'], 'ipproto', 'udp')
    live.require(type(route) is list and len(route) == 1 and route[0].get('dev') == 'tun0'
                 and 'gateway' not in route[0], 'Unexpected resolver UDP route')
    link = live.read_json('TUN link', '/usr/bin/ip', '-j', 'link', 'show', 'dev', 'tun0')
    live.require(type(link) is list and len(link) == 1 and type(link[0].get('mtu')) is int
                 and link[0]['mtu'] >= 1228, 'TUN MTU below IPv4 QUIC Initial size')
    return link[0]['mtu']


def probe(path, digest, net):
    quic.verify_namespace(net)
    live.require(path in ('tun', 'relay') and re.fullmatch('[0-9a-f]{64}', digest),
                 'Invalid DoH3 probe')
    mtu = route_info()
    quic.verify_binary(digest)
    # Fetch uses ordinary TLS/TCP; only its fresh DNS lookup is HTTP/3.
    # The H3 DNS implementation is a dedicated HTTP/3 transport and sets
    # InitialPacketSize=1200, unlike the experimental HTTP/3 fetch client.
    try:
        proc = subprocess.run([str(quic.SING_BOX), '--disable-color', '--config', 'stdin',
                               'tools', 'fetch', '--outbound', 'probe', 'https://' + HOST],
                              input=json.dumps(config(path)).encode(), env=quic.ENV,
                              capture_output=True, timeout=22)
    except subprocess.TimeoutExpired as error:
        outcome = classify(path, None, error.stdout, error.stderr, timed_out=True)
    else:
        outcome = classify(path, proc.returncode, proc.stdout, proc.stderr)
    return dict(outcome, mtu=mtu)


def validate(sample):
    live.require(type(sample) is dict and set(sample) == {'outcome', 'ip', 'mtu'}
                 and sample['outcome'] in ('h3', 'dns-or-fetch-response', 'tls-error',
                                          'no-confirmed-attempt', 'no-dns-response', 'other-error')
                 and type(sample['mtu']) is int and sample['mtu'] >= 1228,
                 'Invalid DoH3 sample')
    if sample['outcome'] == 'h3':
        try:
            valid = type(sample['ip']) is str and ipaddress.IPv4Address(sample['ip']).is_global
        except ValueError:
            valid = False
        live.require(valid, 'Missing valid HTTPS exit IPv4')
    else:
        live.require(sample['ip'] is None, 'Unexpected sample IP')
    return sample


def compare(sample, udp, tcp, udp_ip):
    def take(name, path):
        reply = validate(sample(name, path))
        print(f'CHECK: {name} DoH3 via {path}: {reply["outcome"]} (TUN MTU={reply["mtu"]})',
              flush=True)
        return reply
    direct = take(udp, 'tun')
    if direct['outcome'] != 'h3':
        relay = take(udp, 'relay')
        if relay['outcome'] == 'h3':
            live.require(relay['ip'] == udp_ip, 'Relay DoH3 followed by a different HTTPS exit')
            print('DIAGNOSIS: direct TUN DoH3 unconfirmed; same resolver succeeds via local UoT relay',
                  flush=True)
        elif relay['outcome'] == 'dns-or-fetch-response':
            print('DIAGNOSIS: relay DNS/fetch response observed but full confirmation missing', flush=True)
        elif direct['outcome'] == relay['outcome'] == 'no-dns-response':
            print('DIAGNOSIS: neither DoH3 path returned a confirmed answer; shared upstream or resolver path remains suspect',
                  flush=True)
        else:
            print('DIAGNOSIS: DoH3 probe error; inspect the reported categories before changing network policy',
                  flush=True)
        return False
    live.require(direct['ip'] == udp_ip, 'DoH3 lookup followed by a different HTTPS exit')
    denied = take(tcp, 'tun')
    if denied['outcome'] in ('h3', 'dns-or-fetch-response'):
        raise RuntimeError(f'{tcp} unexpectedly completed a DNS lookup or fetch using the H3-only resolver')
    if denied['outcome'] != 'no-dns-response':
        print('INCONCLUSIVE: TCP-only DoH3 negative sample not confirmed', flush=True)
        return False
    again = take(udp, 'tun')
    if again['outcome'] != 'h3':
        return False
    live.require(again['ip'] == udp_ip, 'DoH3 HTTPS exit changed')
    print(f'PASS: {udp} two independent DoH3 lookups followed by matching HTTPS IPv4', flush=True)
    print(f'PASS: {tcp} no confirmed DoH3 answer between successful UoT samples', flush=True)
    return True


def check(project, udp, tcp):
    live.require(os.getuid() != 0 and os.geteuid() != 0, 'Run as desktop user after sudo -v')
    live.require(udp != tcp and all(re.fullmatch('[a-z][a-z0-9-]{0,19}', n) for n in (udp, tcp)),
                 'Expected distinct profile names')
    cli = project.resolve() / 'castom-firefox'
    digest, version = quic.singbox_identity(cli)
    print(f'CHECK: authorized sing-box {version}; H3-only resolver 1.1.1.1:443', flush=True)

    def snapshots():
        sessions = {}
        for name, mode in ((udp, 'uot-v2'), (tcp, 'off')):
            sessions[name] = live.snapshot(cli, name, mode)
            status = live.read_json(name + ' status', cli, 'status', name)
            live.require(status.get('dns') == DNS, name + ' must use Cloudflare preset')
        live.require(sessions[udp][1] != sessions[tcp][1], 'Profiles share a namespace')
        return sessions

    sessions = snapshots()
    udp_ip = live.check_https(udp, sessions[udp])
    stun = live.probe(sessions[udp], '--tun-udp-readiness')
    live.require(stun == {'stun': [udp_ip] * 2}, 'Fresh STUN/HTTPS exit mismatch')
    print('PASS: fresh small UDP STUN control through the UoT profile', flush=True)
    tcp_ip = live.check_https(tcp, sessions[tcp])
    script = str(Path(__file__).resolve())

    def sample(name, path):
        live.require(path != 'relay' or name == udp, 'Relay probe restricted to UoT profile')
        return live.run_in_namespace(sessions[name], script, '--sample', path, digest)

    passed = compare(sample, udp, tcp, udp_ip)
    live.require(quic.authorized_digest(cli) == digest, 'Protected authorization changed')
    quic.verify_binary(digest)
    live.require(live.check_https(tcp, sessions[tcp]) == tcp_ip,
                 'TCP-only HTTPS exit changed during comparison')
    live.require(sessions == snapshots(), 'Managed session changed during checks')
    print('PASS: both managed namespaces and BPF hooks retained; binary unchanged', flush=True)
    if not passed:
        raise quic.Inconclusive('DoH3 path not fully confirmed; no profile settings changed')
    print('NOTE: DoH3 transport proved; the earlier HTTP/3 trace and Firefox acceptance remain separate')


def main():
    if len(sys.argv) == 5 and sys.argv[1] == '--sample':
        print(json.dumps(probe(*sys.argv[2:])))
        return
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    args = parser.parse_args()
    check(args.project, args.udp_profile, args.tcp_profile)


if __name__ == '__main__':
    try:
        main()
    except quic.Inconclusive as error:
        sys.exit(f'INCONCLUSIVE: {error}')
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
