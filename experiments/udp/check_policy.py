"""Test installed UDP rules in independent TUN and gateway namespaces without host egress."""
import argparse
import errno
import ipaddress
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import socket
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))
from packet import verify_identity
from probe_upstream import MAGIC, Stream, domain_address, open_uot, require

LOCAL = '127.0.0.1'
INBOUND = 1080
PEER = 1081
PUBLIC = '1.1.1.1'
PORT = 19042
DENIED = ('10.0.0.42', '172.16.0.42', '192.168.0.42', '100.64.0.42',
          '169.254.1.42', '192.0.2.42', '198.18.0.42', '2001:db8::42',
          '2606:4700:4700::1111')
CONTROLLER = '/var/cache/castom-firefoxd/trusted/controller/daemon.py'
LINK_LOCAL = '169.254.1.42'
RULE = ('priority', '1', 'to', '169.254.0.0/16', 'ipproto', 'udp', 'prohibit')


class QuietProbe(ValueError):
    """No reply or outbound connection during the observation window."""


def tun_counts():
    # Read the current network namespace, even when /sys is mounted elsewhere.
    for row in Path('/proc/net/dev').read_text().splitlines():
        name, _, data = row.partition(':')
        if name.strip() == 'tun0':
            fields = data.split()
            require(len(fields) == 16, 'Malformed tun0 counters')
            return int(fields[9]), int(fields[1])  # TX from kernel to worker, RX back.
    raise ValueError('Missing tun0 counters')


def tun_evidence(address, before):
    tx, rx = tun_counts()
    routes = json.loads(subprocess.run(
        ['/usr/bin/ip', '-j', 'route', 'get', address], check=True,
        capture_output=True, timeout=3).stdout)
    require(len(routes) == 1 and routes[0].get('dev') == 'tun0'
            and 'gateway' not in routes[0], 'Unexpected route for ' + address)
    require(tx >= before[0] and rx >= before[1], 'tun0 counters reset')
    return f'route=tun0 TX_delta={tx-before[0]} RX_delta={rx-before[1]}'


def cases(role):
    # TUN intercepts port 53 for DoH. Only the gateway should reject it.
    targets = DENIED + (('127.0.0.42', '224.0.0.251') if role == 'gateway' else ())
    ports = (853, 5353, 5355) + ((53,) if role == 'gateway' else ())
    return [(ip, PORT) for ip in targets] + [(PUBLIC, port) for port in ports]


def issue(sock, role, ip, port):
    data = secrets.token_bytes(32)
    if role == 'client':
        sock.connect((str(ip), port))
        sock.sendall(data)
    else:
        sock.connect((LOCAL, INBOUND))
        stream = Stream(sock, seconds=4)
        open_uot(stream)
        # One connected UoT datagram to the isolated gateway only.
        family = 1 if ip.version == 4 else 4
        stream.send(bytes([1, family]) + ip.packed + port.to_bytes(2, 'big')
                    + len(data).to_bytes(2, 'big') + data)


def expect_connect(listener):
    # Stop at the SOCKS request. This peer never forwards or resolves anything.
    with listener.accept()[0] as conn:
        stream = Stream(conn, seconds=4)
        version, count = stream.recv(2)
        require(version == 5 and 0 in stream.recv(count), 'Expected SOCKS5 greeting')
        stream.send(b'\x05\x00')
        request = b'\x05\x01\x00' + domain_address(MAGIC, 0)
        require(stream.recv(len(request)) == request, 'Expected a UoT v2 CONNECT')


def expect_denial(listener, sock, role, label):
    ready, _, _ = select.select([listener, sock], [], [], 4)
    require(listener not in ready, label + ' reached the outbound listener')
    if sock not in ready:
        raise QuietProbe(label + ' inconclusive timeout')
    try:
        reply = sock.recv(1)
    except OSError as exc:
        expected = errno.ECONNREFUSED if role == 'client' else errno.ECONNRESET
        require(exc.errno == expected, label + ' unexpected socket error')
    else:
        require(role == 'gateway' and reply == b'', label + ' unexpected reply')
    require(not select.select([listener], [], [], .10)[0], label + ' delayed outbound connection')


def sample(listener, role, address, port, allowed):
    ip = ipaddress.ip_address(address)
    family = socket.AF_INET6 if role == 'client' and ip.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if role == 'client' else socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        before = tun_counts() if role == 'client' and not allowed else None
        issue(sock, role, ip, port)
        if allowed:
            expect_connect(listener)
        else:
            try:
                expect_denial(listener, sock, role, f'{role} {address} port {port}')
            except QuietProbe as exc:
                detail = tun_evidence(address, before) if before is not None else 'UoT request sent'
                require(not select.select([listener], [], [], .10)[0],
                        f'{role} {address} port {port} delayed outbound connection')
                raise QuietProbe(f'{exc}, {detail}, no outbound connection observed') from None


def kernel_denial(listener):
    target = (LINK_LOCAL, PORT)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        require(sock.connect_ex(target) == errno.EACCES, 'Expected EACCES on link-local UDP connect')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.sendto(secrets.token_bytes(32), target)
        except OSError as exc:
            require(exc.errno == errno.EACCES, 'Wrong error on link-local UDP sendto')
        else:
            raise ValueError('Link-local UDP sendto unexpectedly succeeded')
    require(not select.select([listener], [], [], .10)[0], 'Outbound connection during kernel denial')


def exercise(identity, role, guarded=False):
    verify_identity(identity)
    require(role in ('client', 'gateway'), 'Unknown lab role')
    links = {'lo', 'tun0'} if role == 'client' else {'lo'}
    require({name for _, name in socket.if_nameindex()} == links, 'Unexpected lab interfaces')
    quiet = []
    with socket.socket() as listener:
        listener.bind((LOCAL, INBOUND if role == 'client' else PEER))
        listener.listen()
        listener.settimeout(5)
        sample(listener, role, PUBLIC, PORT, True)
        for ip, port in cases(role):
            if guarded and role == 'client' and ip == LINK_LOCAL:
                kernel_denial(listener)
                continue
            try:
                sample(listener, role, ip, port, False)
            except QuietProbe as exc:
                quiet.append(str(exc))
        sample(listener, role, PUBLIC, PORT, True)
    return quiet


def report(role, output, lab, unit):
    quiet = json.loads(output)
    total = len(cases(role))
    require(type(quiet) is list and len(quiet) <= total
            and all(type(item) is str and item.startswith(role + ' ') for item in quiet),
            'Invalid policy probe summary')
    for item in quiet:
        print('INCONCLUSIVE: ' + item, flush=True)
    if role == 'client' and any(item.startswith('client 169.254.1.42 ') for item in quiet):
        # Never print journal lines. A destination mention is diagnostic only.
        try:
            logs = lab.run('/usr/bin/journalctl', '--unit='+unit, '--no-pager', '-o', 'cat',
                           '-n', '200', root=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            mention = 'unavailable'
        else:
            mention = 'yes' if f'169.254.1.42:{PORT}' in logs.stdout else 'not seen'
        print('INFO: link-local destination in disposable TUN unit journal: ' + mention, flush=True)
    status = 'PARTIAL' if quiet else 'PASS'
    print(f'{status}: {role} rejected {total-len(quiet)}/{total} cases between two public IPv4 UoT controls',
          flush=True)
    return len(quiet)


def check_link_local(config, tag, prefix):
    # Verify the generated configuration separately from worker behavior.
    rules = config['route']['rules']
    udp = dict(inbound=tag, network='udp', action='reject')
    expected = prefix + [dict(udp, port=[53, 853, 5353, 5355]), dict(udp, ip_version=6)]
    require(rules[:len(expected)] == expected and len(rules) > len(expected),
            'Unexpected rule before the UDP address filter')
    deny = rules[len(expected)]
    require(deny == dict(udp, ip_cidr=deny.get('ip_cidr'))
            and type(deny.get('ip_cidr')) is list and '169.254.0.0/16' in deny['ip_cidr'],
            tag + ' missing link-local UDP rejection')


def configs(controller):
    endpoint = dict(kind='SOCKS5', host=LOCAL, ip=LOCAL, port=PEER, credentials=None)
    dns = controller['_dns'].PRESETS['Cloudflare']
    builders = {'client': (controller['tun_config'], (dns, 'dual')),
                'gateway': (controller['gateway_config'], (endpoint, INBOUND, dns, 'dual'))}
    for role, (build, args) in builders.items():
        default = build(*args)
        tag = default['inbounds'][0]['tag']
        reject = dict(inbound=tag, network='udp', action='reject')
        rules = default['route']['rules']
        # Only the TUN DNS interception can precede the default UDP rejection.
        prefix = [dict(inbound=tag, port=53, action='hijack-dns')] if role == 'client' else []
        require(rules[:len(prefix)+1] == prefix + [reject] and default == build(*args, udp='off'),
                role + ' default UDP policy changed')
        config = build(*args, udp='uot-v2')
        check_link_local(config, tag, prefix)
        out, = config['outbounds']
        require(out['type'] == 'socks' and out['server'] == LOCAL
                and out['server_port'] == (INBOUND if role == 'client' else PEER)
                and out.get('udp_over_tcp') == {'enabled': True, 'version': 2},
                'Expected one fixed loopback UoT peer')
        yield role, config


def launch_tun(lab, instance, unit):
    ns = instance.names['client']

    def ready():
        require(lab.unit_state(unit) == 'active', 'TUN worker exited')
        links = json.loads(lab.output(lab.IP, '-j', '-n', ns, 'addr', 'show', root=True))
        try:
            lab.tun_topology.check_links(links, ready=True, mode='dual')
        except ValueError:
            return False
        return True

    lab.wait(ready, 20)
    for family in ('-4', '-6'):
        lab.run(lab.IP, family, '-n', ns, 'route', 'add', 'default', 'dev', 'tun0', root=True)


def check_defaults(profile, ping):
    net = profile['net']
    for mode, expected in ((None, {}), ('tun', {'network_mode': 'tun'})):
        config = profile['mode_args'](argparse.Namespace(network_mode=mode))
        require(net.udp_mode(config) == 'off' and net.start_fields(config, ping) == expected,
                'Unexpected default profile UDP fields')


def live(project, candidate=False):
    require(os.getuid() and os.geteuid(), 'Run as the desktop user after sudo -v')
    core = project / 'app/core'
    sys.path.insert(0, str(core))
    from update_guard import guard
    with guard(project=project, expected_layout=2):
        profile = runpy.run_path(str(core / 'profile.py'))
        from rpc import call
        check_defaults(profile, call('ping'))
        print('PASS: installed profile and launch defaults omit UDP opt-in', flush=True)
        run_lab(project, candidate)


def candidate_rules(tmp):
    # Import the checkout as the desktop user, just as in the source tests.
    # Only the rule validator is used. The lab's privileged argv is fixed here.
    root = HERE.parents[2]
    for path in (root / 'runtime-controller/daemon.py', root / 'payload/system/controller/dns_settings.py'):
        (Path(tmp) / path.name).write_bytes(path.read_bytes())
    return runpy.run_path(str(Path(tmp) / 'daemon.py'))


def install_rule(lab, namespace, source):
    require(source.get('LINK_LOCAL_RULE') == RULE, 'Lab and controller link-local rules differ')
    lab.run(lab.IP, '-4', '-n', namespace, 'rule', 'add', *RULE, root=True)
    rows = json.loads(lab.output(lab.IP, '-j', '-4', '-n', namespace, 'rule', 'show', root=True))
    try:
        source['check_link_local_rule'](rows)
    except ValueError as exc:
        raise ValueError(f'{exc} in disposable namespace: {rows[:2]}') from None
    tcp = json.loads(lab.output(lab.IP, '-j', '-4', '-n', namespace,
                                'route', 'get', LINK_LOCAL, 'ipproto', 'tcp', root=True))
    require(len(tcp) == 1 and tcp[0].get('dev') == 'tun0', 'TCP route changed by UDP guard')


def run_lab(project, candidate=False):
    import live_uot_lab as lab
    digest = lab.verified_binary(project)
    instance = lab.Lab()
    incomplete = 0
    print('Disposable policy lab:', instance.prefix, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        installed = runpy.run_path(CONTROLLER)
        source = candidate_rules(tmp) if candidate else installed
        guarded = 'LINK_LOCAL_RULE' in source
        require(not candidate or guarded, 'Candidate guard is missing')
        if guarded:
            print('Link-local UDP guard:', 'checkout candidate' if candidate else 'installed controller',
                  flush=True)
        for role, config in configs(installed):
            path = Path(tmp) / (role + '.json')
            path.write_text(json.dumps(config))
            path.chmod(0o600)
            lab.run(lab.BIN, 'check', '-c', path)
            instance.configs[role] = path
        print('PASS: installed TUN and gateway builders default to UDP off', flush=True)
        print('PASS: both generated UoT configurations explicitly reject 169.254.0.0/16', flush=True)
        try:
            for role in ('client', 'gateway'):
                instance.make_namespace(role)
                unit = instance.proxy(role)
                if role == 'client':
                    launch_tun(lab, instance, unit)
                    if guarded:
                        install_rule(lab, instance.names[role], source)
                else:
                    lab.wait(lambda: instance.listener(role, INBOUND))
                instance.topology(role, tun=role == 'client')
                result = lab.run(lab.IP, 'netns', 'exec', instance.names[role], '/usr/bin/setpriv',
                                 '--reuid='+str(os.getuid()), '--regid='+str(os.getgid()),
                                 '--clear-groups', '--inh-caps=-all', '--ambient-caps=-all',
                                 '--bounding-set=-all', '--no-new-privs', '/usr/bin/python3',
                                 '-I', '-B', HERE, '--guarded-child' if guarded and role == 'client' else '--child',
                                 instance.created[role], role,
                                 root=True, check=False, timeout=90)
                require(result.returncode == 0, role + ' failed: ' + result.stderr.strip())
                instance.topology(role, tun=role == 'client')
                instance.verify_process(role, unit, tun=role == 'client')
                incomplete += report(role, result.stdout, lab, unit)
                if guarded and role == 'client':
                    print('PASS: link-local UDP connect and sendto returned EACCES, TCP route preserved',
                          flush=True)
        finally:
            instance.cleanup()
    require(lab.verified_binary(project) == digest, 'Managed binary changed during lab')
    if incomplete:
        print(f'INCONCLUSIVE: {incomplete} case(s) without explicit rejection, managed binary unchanged',
              file=sys.stderr)
        sys.exit(2)
    print('PASS: isolated destination policy checks complete, managed binary unchanged')


if __name__ == '__main__':
    try:
        if len(sys.argv) == 4 and sys.argv[1] in ('--child', '--guarded-child'):
            print(json.dumps(exercise(*sys.argv[2:], guarded=sys.argv[1] == '--guarded-child')))
        else:
            parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
            parser.add_argument('project', type=Path)
            parser.add_argument('--candidate-link-local', action='store_true',
                                help='Test the checkout guard in the disposable TUN namespace before upgrading')
            args = parser.parse_args()
            live(args.project.resolve(), args.candidate_link_local)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
