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
    require(sock in ready, label + ' inconclusive timeout')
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
        issue(sock, role, ip, port)
        if allowed:
            expect_connect(listener)
        else:
            expect_denial(listener, sock, role, f'{role} {address} port {port}')


def exercise(identity, role):
    verify_identity(identity)
    require(role in ('client', 'gateway'), 'Unknown lab role')
    links = {'lo', 'tun0'} if role == 'client' else {'lo'}
    require({name for _, name in socket.if_nameindex()} == links, 'Unexpected lab interfaces')
    with socket.socket() as listener:
        listener.bind((LOCAL, INBOUND if role == 'client' else PEER))
        listener.listen()
        listener.settimeout(5)
        sample(listener, role, PUBLIC, PORT, True)
        for ip, port in cases(role):
            sample(listener, role, ip, port, False)
        sample(listener, role, PUBLIC, PORT, True)
    print(f'PASS: {role} rejected {len(cases(role))} cases between two public IPv4 UoT controls')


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


def live(project):
    require(os.getuid() and os.geteuid(), 'Run as the desktop user after sudo -v')
    core = project / 'app/core'
    sys.path.insert(0, str(core))
    from update_guard import guard
    with guard(project=project, expected_layout=2):
        profile = runpy.run_path(str(core / 'profile.py'))
        from rpc import call
        check_defaults(profile, call('ping'))
        print('PASS: installed profile and launch defaults omit UDP opt-in', flush=True)
        run_lab(project)


def run_lab(project):
    import live_uot_lab as lab
    digest = lab.verified_binary(project)
    instance = lab.Lab()
    print('Disposable policy lab:', instance.prefix, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        for role, config in configs(runpy.run_path(CONTROLLER)):
            path = Path(tmp) / (role + '.json')
            path.write_text(json.dumps(config))
            path.chmod(0o600)
            lab.run(lab.BIN, 'check', '-c', path)
            instance.configs[role] = path
        print('PASS: installed TUN and gateway builders default to UDP off', flush=True)
        try:
            for role in ('client', 'gateway'):
                instance.make_namespace(role)
                unit = instance.proxy(role)
                if role == 'client':
                    launch_tun(lab, instance, unit)
                else:
                    lab.wait(lambda: instance.listener(role, INBOUND))
                instance.topology(role, tun=role == 'client')
                result = lab.run(lab.IP, 'netns', 'exec', instance.names[role], '/usr/bin/setpriv',
                                 '--reuid='+str(os.getuid()), '--regid='+str(os.getgid()),
                                 '--clear-groups', '--inh-caps=-all', '--ambient-caps=-all',
                                 '--bounding-set=-all', '--no-new-privs', '/usr/bin/python3',
                                 '-I', '-B', HERE, '--child', instance.created[role], role,
                                 root=True, check=False, timeout=60)
                require(result.returncode == 0, role + ' failed: ' + result.stderr.strip())
                instance.topology(role, tun=role == 'client')
                instance.verify_process(role, unit, tun=role == 'client')
                print(result.stdout.strip(), flush=True)
        finally:
            instance.cleanup()
    require(lab.verified_binary(project) == digest, 'Managed binary changed during lab')
    print('PASS: isolated destination policy checks complete, managed binary unchanged')


if __name__ == '__main__':
    try:
        if len(sys.argv) == 4 and sys.argv[1] == '--child':
            exercise(*sys.argv[2:])
        else:
            parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
            parser.add_argument('project', type=Path)
            live(parser.parse_args().project.resolve())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
