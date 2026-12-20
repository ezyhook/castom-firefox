"""Exercise managed startup with an authenticated, deliberately TCP-only SOCKS5 peer."""
import argparse
from contextlib import contextmanager
import errno
import ipaddress
import os
from pathlib import Path
import secrets
import select
import socket
import socketserver
import subprocess
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.udp import check_managed as live
from experiments.udp.check_managed import require
from experiments.udp.probe_upstream import MAGIC, Stream, domain_address

LOCAL = '127.0.0.1'
REFUSAL = 'Protected UDP readiness failed; check SOCKS5 UoT v2 support'


class TCPOnly(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.serve(Stream(self.request))
        except (OSError, ValueError):
            # The gateway self-test connects and closes without a greeting.
            return

    def serve(self, client):
        version, count = client.recv(2)
        if version != 5 or 2 not in client.recv(count):
            return
        client.send(b'\x05\x02')
        if client.recv(1) != b'\x01':
            return
        for key in ('user', 'password'):
            value = client.recv(client.recv(1)[0])
            if not secrets.compare_digest(value, self.server.secret[key].encode()):
                return
        client.send(b'\x01\x00')
        version, command, reserved, kind = client.recv(4)
        if (version, command, reserved) != (5, 1, 0):
            self.server.unexpected.set()
            return
        if kind == 3:
            size = client.recv(1)[0]
            if bytes([kind, size]) + client.recv(size + 2) == domain_address(MAGIC, 0):
                client.send(b'\x05\x07\x00\x01' + bytes(6))  # Command not supported.
                self.server.rejected.set()
                return
        elif kind == 1:
            address = client.recv(4)
            port = client.recv(2)
            ip = ipaddress.IPv4Address(address)
            if ip.is_global and not ip.is_multicast and int.from_bytes(port, 'big') == 443:
                self.forward(client, address + port)
                return
        self.server.unexpected.set()

    def forward(self, client, target):
        # The only dial is to the existing, unauthenticated loopback SOCKS5 upstream.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
            peer.settimeout(8)
            peer.connect((LOCAL, self.server.upstream))
            stream = Stream(peer)
            stream.send(b'\x05\x01\x00')
            if stream.recv(2) != b'\x05\x00':
                return
            stream.send(b'\x05\x01\x00\x01' + target)
            while True:
                ready, _, _ = select.select([peer, self.request], [], [], 30)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    (peer if source is self.request else self.request).sendall(data)


@contextmanager
def tcp_only(upstream):
    with socketserver.ThreadingTCPServer((LOCAL, 0), TCPOnly) as server:
        server.daemon_threads = True
        server.upstream = upstream
        server.secret = dict(user='probe', password=secrets.token_hex(24))
        server.rejected = threading.Event()
        server.unexpected = threading.Event()
        thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def gateway_port():
    for port in range(1199, 1100, -1):
        with socket.socket() as sock:
            try:
                sock.bind((LOCAL, port))
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
            else:
                return port
    raise RuntimeError('No free gateway port')


def clean(project, call, name):
    require(not os.path.lexists(project / 'data/profiles' / name), 'Profile identity occupied')
    require(call('idle', name=name) == 'PASS: idle', 'Probe units still active')
    for path in ('/run/netns/castom-firefox4-', '/run/castom-firefoxd/runs/',
                 '/sys/fs/bpf/castom_firefoxd/'):
        subprocess.run(['/usr/bin/sudo', '-n', '/usr/bin/test', '!', '-e', path + name],
                       check=True, timeout=5)


def refuse(project, call, udp):
    status = call('status', name=udp)
    port = status['upstream']
    require(status.get('protocol') == 'SOCKS5' and status.get('upstream_ip') == LOCAL
            and type(port) is int and 1024 <= port <= 65535 and not 1101 <= port <= 1199,
            'Expected a local SOCKS5 upstream outside the managed gateway range')
    require(status['dns']['port'] == 443, 'This check requires DoH on TCP port 443')
    require(os.getenv('WAYLAND_DISPLAY'), 'Run from the Wayland desktop')
    name = 'uot-' + secrets.token_hex(6)
    clean(project, call, name)
    print(f'CHECK: temporary session {name}', flush=True)
    with tcp_only(port) as server:
        endpoint = dict(kind='SOCKS5', host=LOCAL, ip=LOCAL,
                        port=server.server_address[1], credentials=server.secret)
        try:
            call('start', name=name, endpoint=endpoint, gateway=gateway_port(),
                 wayland=os.environ['WAYLAND_DISPLAY'], dns=status['dns'],
                 ip_mode='ipv4', network_mode='tun', udp_mode='uot-v2')
        except ValueError as exc:
            if str(exc) != REFUSAL:
                phase = 'TUN readiness' if str(exc) == 'Protected TUN readiness failed' else 'startup'
                raise RuntimeError(f'Unexpected {phase} error, check the controller journal for {name}') from None
        else:
            raise RuntimeError('Controller accepted a TCP-only peer for mandatory UDP')
        finally:
            clean(project, call, name)
        require(server.rejected.is_set() and not server.unexpected.is_set(),
                'Missing explicit UoT v2 refusal or unexpected SOCKS request')
    print('PASS: UoT v2 CONNECT rejected, controller refused startup and cleaned up', flush=True)


def compare(project, call, udp, control):
    cli = project / 'castom-firefox'
    before = live.check(cli, udp, control)
    try:
        refuse(project, call, udp)
    finally:
        require(live.check(cli, udp, control) == before, 'Existing session changed during refusal')
    print('PASS: both original managed sessions survived incompatible upstream startup')


def check(project, udp, control):
    require(os.getuid() and os.geteuid(), 'Run as the desktop user after sudo -v')
    sys.path.insert(0, str(project / 'app/core'))
    from rpc import call
    from update_guard import guard
    with guard(project=project, expected_layout=2):
        compare(project, call, udp, control)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    args = parser.parse_args()
    try:
        check(args.project.resolve(), args.udp_profile, args.tcp_profile)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
