"""Development-only HTTP/3 transport check in existing managed TUN sessions."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.udp import check_managed as live
from dns_probe import dns_query, validate_reply
from dns_settings import PRESETS

CURL = '/usr/bin/curl'
SING_BOX = Path('/var/cache/castom-firefoxd/trusted/bin/sing-box')
DNS = PRESETS['Cloudflare']
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
TRANSPORT_ERRORS = {7, 28, 55, 56, 96}
TRACE = '/cdn-cgi/trace'
REVIEWED_FETCH_VERSIONS = {'1.14.8', '1.14.9'}


class Inconclusive(RuntimeError):
    pass


def curl_supports_http3():
    result = subprocess.run([CURL, '-q', '--version'], env=ENV,
                            capture_output=True, timeout=5, check=True)
    return any(b'HTTP3' in line.split() for line in result.stdout.splitlines()
               if line.startswith(b'Features:'))


def authorized_digest(cli):
    digest = live.read_json('Controller authorization', cli, 'ping').get('active_sha256')
    live.require(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest),
                 'Missing authorized sing-box digest')
    return digest


def verify_binary(digest):
    info = SING_BOX.stat()
    live.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                 and not info.st_mode & 0o022 and not SING_BOX.is_symlink(),
                 'Unexpected trusted binary ownership or permissions')
    with SING_BOX.open('rb') as binary:
        live.require(hashlib.file_digest(binary, 'sha256').hexdigest() == digest,
                     'Protected sing-box digest mismatch')


def singbox_identity(cli):
    digest = authorized_digest(cli)
    verify_binary(digest)
    result = subprocess.run([str(SING_BOX), 'version'], env=ENV, capture_output=True,
                            timeout=5, check=True)
    lines = result.stdout.decode('ascii', 'replace').splitlines()
    version = lines[0].removeprefix('sing-box version ') if lines else ''
    tags = next((line[6:].split(',') for line in lines if line.startswith('Tags: ')), [])
    if version not in REVIEWED_FETCH_VERSIONS or 'with_quic' not in {tag.strip() for tag in tags}:
        raise Inconclusive('System curl lacks HTTP3; protected sing-box fetch requires a reviewed QUIC build')
    return digest, version


def trace_ip(body, protocol):
    # The trace contains the public exit IP; never include the body in reports.
    if not body or len(body) > 8192:
        return None
    try:
        fields = {}
        for line in body.decode('ascii').splitlines():
            key, value = line.split('=', 1)
            if not key or key in fields:
                return None
            fields[key] = value
        if (fields.get('h'), fields.get('http'), fields.get('visit_scheme')) != (
                DNS['host'], protocol, 'https'):
            return None
        address = ipaddress.IPv4Address(fields['ip'])
        return str(address) if address.is_global else None
    except (UnicodeError, ValueError, KeyError):
        return None


def trace_result(outcome, ip=None):
    return {'outcome': outcome, 'ip': ip}


def curl_trace():
    result = subprocess.run(
        [CURL, '-q', '--ipv4', '--proxy', '', '--noproxy', '*',
         '--resolve', f'{DNS["host"]}:{DNS["port"]}:{DNS["ip"]}',
         '--http2', '--proto', '=https', '--connect-timeout', '6',
         '--max-time', '12', '--max-filesize', '8192', '--silent', '--show-error',
         '--write-out', '\n%{http_version}\t%{http_code}',
         f'https://{DNS["host"]}{TRACE}'],
        env=ENV, capture_output=True, timeout=17)
    body, sep, meta = result.stdout.rpartition(b'\n')
    if result.returncode == 0 and sep and meta == b'2\t200':
        ip = trace_ip(body, 'http/2')
        if ip:
            return trace_result('h2', ip)
    return trace_result('unexpected')


def fetch_config():
    # No inbounds, system DNS, proxy, cache file, or user configuration.
    # Only the selected hostname has a static IPv4 answer.
    return {
        'log': {'level': 'info'},
        'dns': {'servers': [{'type': 'hosts', 'tag': 'pinned', 'path': ['/dev/null'],
                             'predefined': {DNS['host']: [DNS['ip']]}}],
                'final': 'pinned', 'strategy': 'ipv4_only', 'disable_cache': True},
        'outbounds': [{'type': 'direct', 'tag': 'probe', 'domain_resolver': 'pinned'}],
        'route': {'final': 'probe'}
    }


def singbox_trace(digest):
    verify_binary(digest)
    # Reviewed fetch source chooses http3.Transport for the http3:// scheme.
    # Unlike a normal HTTPS URL, it has no TCP or HTTP/2 transport fallback.
    attempted = f'outbound packet connection to {DNS["host"]}:443'.encode()
    try:
        result = subprocess.run(
            [str(SING_BOX), '--disable-color', '--config', 'stdin', 'tools',
             'fetch', '--outbound', 'probe', f'http3://{DNS["host"]}{TRACE}'],
            input=json.dumps(fetch_config()).encode(), env=ENV,
            capture_output=True, timeout=14)
    except subprocess.TimeoutExpired as error:
        if error.stdout:
            return trace_result('response')
        return trace_result('no-response' if attempted in (error.stderr or b'') else 'unexpected')
    if result.returncode == 0:
        ip = trace_ip(result.stdout, 'http/3')
        if ip and attempted in result.stderr:
            return trace_result('h3', ip)
        # Successful fetch means an HTTP/3 response, even if it is not the expected trace.
        return trace_result('response')
    if result.stdout:
        return trace_result('response')
    errors = (b'connection refused', b'no recent network activity', b'i/o timeout',
              b'network is unreachable', b'host is unreachable', b'context deadline exceeded')
    if attempted in result.stderr and any(error in result.stderr.lower() for error in errors):
        return trace_result('no-response')
    return trace_result('unexpected')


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


def verify_namespace(net):
    controller = runpy.run_path(live.CONTROLLER)
    controller['verify_probe_identity'](net)
    live.require({name for _, name in socket.if_nameindex()} == {'lo', 'tun0'},
                 'Unexpected namespace interfaces')


def child(mode, net):
    verify_namespace(net)
    return request(mode)


def trace_child(mode, digest, net):
    verify_namespace(net)
    live.require(mode in ('h2', 'h3') and re.fullmatch('[0-9a-f]{64}', digest),
                 'Invalid trace sample request')
    return curl_trace() if mode == 'h2' else singbox_trace(digest)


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


def validate_trace_sample(result):
    live.require(type(result) is dict and set(result) == {'outcome', 'ip'}
                 and result['outcome'] in ('h2', 'h3', 'response', 'no-response', 'unexpected'),
                 'Invalid trace sample')
    if result['outcome'] in ('h2', 'h3'):
        try:
            valid = type(result['ip']) is str and ipaddress.IPv4Address(result['ip']).is_global
        except ValueError:
            valid = False
        live.require(valid, 'Missing valid trace IPv4')
    else:
        live.require(result['ip'] is None, 'Unexpected trace IP')
    return result


def check_trace_transports(sample, udp, tcp):
    def positive(name, mode):
        result = validate_trace_sample(sample(name, mode))
        if result['outcome'] != mode:
            raise Inconclusive(f'{name} {mode} trace not confirmed ({result["outcome"]})')
        return result['ip']
    first_udp = positive(udp, 'h2')
    first_tcp = positive(tcp, 'h2')
    if positive(udp, 'h3') != first_udp:
        raise Inconclusive(f'{udp} HTTP/2 and HTTP/3 exit IPv4 differ')
    denied = validate_trace_sample(sample(tcp, 'h3'))
    if denied['outcome'] in ('h3', 'response'):
        raise RuntimeError(f'{tcp} unexpectedly received an HTTP/3 response')
    if denied['outcome'] != 'no-response':
        raise Inconclusive(f'{tcp} HTTP/3 negative sample not confirmed')
    if positive(udp, 'h3') != first_udp:
        raise Inconclusive(f'{udp} HTTP/3 exit IPv4 changed')
    if positive(tcp, 'h2') != first_tcp:
        raise Inconclusive(f'{tcp} HTTP/2 exit IPv4 changed')


def check(project, udp, tcp, engine='auto'):
    live.require(os.getuid() != 0 and os.geteuid() != 0, 'Run as desktop user after sudo -v')
    live.require(udp != tcp and all(re.fullmatch('[a-z][a-z0-9-]{0,19}', name)
                                   for name in (udp, tcp)), 'Expected two distinct profile names')
    cli = project.resolve() / 'castom-firefox'
    if engine in ('auto', 'curl'):
        if curl_supports_http3():
            engine = 'curl'
        elif engine == 'curl':
            raise Inconclusive('System curl lacks HTTP3 support; Firefox settings unchanged')
        else:
            engine = 'sing-box'
    digest = None
    if engine == 'sing-box':
        digest, version = singbox_identity(cli)
        print(f'CHECK: protected sing-box {version} HTTP/3-only fetch; curl HTTP/2 trace controls',
              flush=True)
    else:
        live.require(engine == 'curl', 'Unknown HTTP/3 engine')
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

    if engine == 'curl':
        def sample(name, mode):
            return live.run_in_namespace(sessions[name], script, '--sample', mode)
        code = check_transports(sample, udp, tcp)
    else:
        def sample(name, mode):
            return live.run_in_namespace(sessions[name], script, '--trace', mode, digest)
        check_trace_transports(sample, udp, tcp)
        live.require(authorized_digest(cli) == digest, 'Protected sing-box authorization changed')
        verify_binary(digest)
    live.require(sessions == snapshots(), 'Managed session changed during checks')
    if engine == 'curl':
        print(f'PASS: {udp} two HTTP/3-only DoH replies between HTTP/2 control requests')
        print(f'PASS: {tcp} HTTP/2 DoH before and after no HTTP/3 response (curl={code})')
    else:
        print(f'PASS: {udp} two HTTP/3-only trace replies match HTTP/2 exit IPv4')
        print(f'PASS: {tcp} HTTP/2 trace before and after bounded HTTP/3 no-response')
        print('PASS: protected sing-box authorization and binary digest unchanged')
    print('PASS: both managed namespaces and BPF hooks retained')
    print('NOTE: bounded HTTP/3 transport sample; Firefox HTTP/3 and WebRTC unchanged')


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--sample':
        print(json.dumps(child(*sys.argv[2:])))
        return
    if len(sys.argv) == 5 and sys.argv[1] == '--trace':
        print(json.dumps(trace_child(*sys.argv[2:])))
        return
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    parser.add_argument('--engine', choices=('auto', 'curl', 'sing-box'), default='auto')
    args = parser.parse_args()
    check(args.project, args.udp_profile, args.tcp_profile, args.engine)


if __name__ == '__main__':
    try:
        main()
    except Inconclusive as error:
        sys.exit(f'INCONCLUSIVE: {error}')
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
