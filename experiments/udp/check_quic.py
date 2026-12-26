"""Development-only HTTP/3 transport check in existing managed TUN sessions."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.udp import check_managed as live
from dns_probe import dns_query, validate_reply
from dns_settings import PRESETS

CURL = '/usr/bin/curl'
DNS = PRESETS['Cloudflare']
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
TRANSPORT_ERRORS = {7, 28, 55, 56, 96}


class Inconclusive(RuntimeError):
    pass


def curl_supports_http3():
    result = subprocess.run([CURL, '-q', '--version'], env=ENV,
                            capture_output=True, timeout=5, check=True)
    return any(b'HTTP3' in line.split() for line in result.stdout.splitlines()
               if line.startswith(b'Features:'))


def request(mode):
    live.require(mode in ('h2', 'h3'), 'Unknown HTTP mode')
    query = dns_query()
    result = subprocess.run(
        [CURL, '-q', '--ipv4', '--proxy', '', '--noproxy', '*',
         '--resolve', f'{DNS["host"]}:{DNS["port"]}:{DNS["ip"]}',
         '--http3-only' if mode == 'h3' else '--http2',
         '--proto', '=https', '--connect-timeout', '6', '--max-time', '12',
         '--max-filesize', '65535', '--silent', '--show-error',
         '--header', 'Content-Type: application/dns-message',
         '--header', 'Accept: application/dns-message',
         '--data-binary', '@-', '--write-out',
         '\n%{http_version}\t%{http_code}\t%{content_type}',
         f'https://{DNS["host"]}{DNS["path"]}'],
        input=query, capture_output=True, env=ENV, timeout=17)
    body, sep, meta = result.stdout.rpartition(b'\n')
    fields = meta.decode('ascii', 'replace').split('\t')
    live.require(sep and len(fields) == 3, 'Missing curl HTTP metadata')
    version, status, content_type = fields
    live.require(version in ('0', '1', '1.0', '1.1', '2', '3')
                 and re.fullmatch('[0-9]{3}', status), 'Invalid curl HTTP metadata')
    valid = False
    if (result.returncode == 0 and status == '200' and len(body) <= 65535
            and content_type.split(';')[0].strip().lower() == 'application/dns-message'):
        try:
            validate_reply(query, body)
            valid = True
        except ValueError:
            pass
    # Keep IP addresses and the DNS reply itself out of the report.
    return dict(curl=result.returncode, http=version, status=status, dns=valid)


def child(mode, net):
    controller = runpy.run_path(live.CONTROLLER)
    controller['verify_probe_identity'](net)
    live.require({name for _, name in socket.if_nameindex()} == {'lo', 'tun0'},
                 'Unexpected namespace interfaces')
    return request(mode)


def validate_sample(result):
    live.require(type(result) is dict and set(result) == {'curl', 'http', 'status', 'dns'}
                 and type(result['curl']) is int and 0 <= result['curl'] <= 255
                 and result['http'] in ('0', '1', '1.0', '1.1', '2', '3')
                 and type(result['status']) is str and re.fullmatch('[0-9]{3}', result['status'])
                 and type(result['dns']) is bool, 'Invalid HTTP sample')
    return result


def success(result, version):
    return result == dict(curl=0, http=version, status='200', dns=True)


def check_transports(sample, udp, tcp):
    def positive(name, mode, version):
        result = validate_sample(sample(name, mode))
        if not success(result, version):
            raise Inconclusive(f'{name} HTTP/{version} not confirmed (curl={result["curl"]}, '
                               f'HTTP={result["http"]}, status={result["status"]})')
    positive(udp, 'h2', '2')
    positive(tcp, 'h2', '2')
    positive(udp, 'h3', '3')
    denied = validate_sample(sample(tcp, 'h3'))
    if denied['http'] == '3':
        raise RuntimeError(f'{tcp} unexpectedly negotiated HTTP/3')
    if not (denied['curl'] in TRANSPORT_ERRORS and denied['http'] == '0'
            and denied['status'] == '000' and denied['dns'] is False):
        raise Inconclusive(f'{tcp} unexpected HTTP/3 probe result (curl={denied["curl"]}, '
                           f'HTTP={denied["http"]}, status={denied["status"]})')
    positive(udp, 'h3', '3')
    positive(tcp, 'h2', '2')
    return denied['curl']


def check(project, udp, tcp):
    live.require(os.getuid() != 0 and os.geteuid() != 0, 'Run as desktop user after sudo -v')
    live.require(udp != tcp and all(re.fullmatch('[a-z][a-z0-9-]{0,19}', name)
                                   for name in (udp, tcp)), 'Expected two distinct profile names')
    if not curl_supports_http3():
        raise Inconclusive('System curl lacks HTTP3 support; Firefox settings unchanged')
    cli = project.resolve() / 'castom-firefox'
    profiles = [(udp, 'uot-v2'), (tcp, 'off')]

    def snapshots():
        sessions = {}
        for name, mode in profiles:
            sessions[name] = live.snapshot(cli, name, mode)
            status = live.read_json(name + ' status', cli, 'status', name)
            live.require(status.get('dns') == DNS, name + ' must use the Cloudflare preset')
        live.require(sessions[udp][1] != sessions[tcp][1], 'Profiles share a namespace')
        return sessions

    sessions = snapshots()
    script = str(Path(__file__).resolve())

    def sample(name, mode):
        return live.run_in_namespace(sessions[name], script, '--sample', mode)

    code = check_transports(sample, udp, tcp)
    live.require(sessions == snapshots(), 'Managed session changed during checks')
    print(f'PASS: {udp} two HTTP/3-only DoH replies between HTTP/2 control requests')
    print(f'PASS: {tcp} HTTP/2 DoH before and after no HTTP/3 response (curl={code})')
    print('PASS: both managed namespaces and BPF hooks retained')
    print('NOTE: bounded HTTP/3 transport sample; Firefox HTTP/3 and WebRTC unchanged')


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--sample':
        print(json.dumps(child(*sys.argv[2:])))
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
    except Inconclusive as error:
        sys.exit(f'INCONCLUSIVE: {error}')
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
