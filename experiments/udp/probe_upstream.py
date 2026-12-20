"""Development-only, non-root UoT v2 capability probe; no browser traffic."""

import argparse
import ctypes
import errno
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import struct
import sys
import time

# https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/
MAGIC = 'sp.v2.udp-over-tcp.arpa'
# https://developers.cloudflare.com/realtime/turn/
STUN_HOST = 'stun.cloudflare.com'
STUN_PORT = 3478
# RFC 8489 Binding requests and XOR-MAPPED-ADDRESS.
COOKIE = 0x2112A442


def require(ok, message):
    if not ok:
        raise ValueError(message)


def public_address(value):
    address = ipaddress.ip_address(value)
    require(address.is_global and not address.is_multicast,
            'Expected a public unicast IP address')
    return address


def domain_address(host, port):
    name = host.encode('ascii')
    require(0 < len(name) <= 255 and 0 <= port <= 65535, 'Invalid SOCKS address')
    return b'\x03' + bytes([len(name)]) + name + struct.pack('!H', port)


def seal_network():
    """No additional sockets or connections in this single-threaded probe."""
    lib = ctypes.CDLL('libseccomp.so.2', use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                     ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    require(ctx, 'Cannot initialize seccomp')
    try:
        # x86_64 Linux: block socket creation, new connections and alternate
        # ways of acquiring a network socket. No untrusted code is run.
        for name in ('socket', 'socketpair', 'connect', 'io_uring_setup',
                     'io_uring_enter', 'io_uring_register', 'pidfd_getfd',
                     'recvmsg', 'recvmmsg'):
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            require(nr >= 0 and lib.seccomp_rule_add(
                ctx, 0x00050000 | errno.EPERM, nr, 0) == 0,
                'Cannot forbid syscall: ' + name)
        require(lib.seccomp_load(ctx) == 0, 'Cannot load seccomp')
    finally:
        lib.seccomp_release(ctx)
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
                  if ':' in line)
    require(status['Seccomp'].strip() == '2' and status['NoNewPrivs'].strip() == '1',
            'Seccomp or no-new-privileges not active')
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family, socket.SOCK_DGRAM):
                raise ValueError('Direct UDP socket creation unexpectedly allowed')
        except OSError as exc:
            require(exc.errno == errno.EPERM, 'Unexpected UDP socket error')


class Stream:
    def __init__(self, sock, seconds=25):
        self.sock = sock
        self.deadline = time.monotonic() + seconds

    def timeout(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('UoT probe deadline expired')
        self.sock.settimeout(min(remaining, 8))

    def send(self, data):
        self.timeout()
        self.sock.sendall(data)

    def recv(self, size):
        data = bytearray()
        while len(data) < size:
            self.timeout()
            chunk = self.sock.recv(size - len(data))
            require(chunk, 'SOCKS/UoT stream closed')
            data.extend(chunk)
        return bytes(data)


def open_uot(stream):
    stream.send(b'\x05\x01\x00')  # SOCKS5, no authentication.
    require(stream.recv(2) == b'\x05\x00', 'SOCKS5 no-auth method not accepted')
    # Only CONNECT to the UoT v2 sentinel, never UDP ASSOCIATE.
    stream.send(b'\x05\x01\x00' + domain_address(MAGIC, 0))
    version, status, reserved, atyp = stream.recv(4)
    require(version == 5 and reserved == 0 and status == 0,
            f'SOCKS5 UoT CONNECT refused (status {status})')
    if atyp == 1:
        stream.recv(4)
    elif atyp == 4:
        stream.recv(16)
    elif atyp == 3:
        size = stream.recv(1)[0]
        require(size > 0, 'Invalid SOCKS5 bound domain')
        stream.recv(size)
    else:
        raise ValueError('Invalid SOCKS5 address type')
    stream.recv(2)


def connect_uot(stream, target=None):
    open_uot(stream)
    # UoT v2 connected mode: destination is sent once, then length+data.
    if target is None:
        address = domain_address(STUN_HOST, STUN_PORT)
    else:
        ip = public_address(target)
        require(ip.version == 4, 'Expected a public IPv4 STUN target')
        address = b'\x01' + ip.packed + struct.pack('!H', STUN_PORT)
    stream.send(b'\x01' + address)


def request(transaction):
    require(len(transaction) == 12, 'Invalid STUN transaction')
    return struct.pack('!HHI12s', 1, 0, COOKIE, transaction)


def mapped_address(data, transaction):
    require(len(data) >= 20, 'Short STUN response')
    kind, length, cookie, received = struct.unpack_from('!HHI12s', data)
    require(kind == 0x0101 and cookie == COOKIE and received == transaction
            and length == len(data) - 20 and length % 4 == 0,
            'Invalid STUN Binding success response or transaction')
    pos = 20
    mapped = None
    while pos < len(data):
        require(pos + 4 <= len(data), 'Short STUN attribute')
        kind, size = struct.unpack_from('!HH', data, pos)
        pos += 4
        require(pos + (size + 3)//4*4 <= len(data), 'Truncated STUN attribute')
        value = data[pos:pos+size]
        pos += (size+3)//4*4
        if kind != 0x0020:
            continue
        require(mapped is None and size in (8, 20) and value[0] == 0,
                'Invalid or duplicate XOR-MAPPED-ADDRESS')
        family = value[1]
        require((family, size) in ((1, 8), (2, 20)), 'Invalid STUN address family')
        port = struct.unpack_from('!H', value, 2)[0] ^ (COOKIE >> 16)
        require(port != 0, 'Invalid STUN mapped port')
        mask = struct.pack('!I', COOKIE) + transaction
        mapped = public_address(bytes(a ^ b for a, b in zip(value[4:], mask)))
    require(mapped is not None, 'Missing XOR-MAPPED-ADDRESS')
    return mapped


def exchange(stream):
    transaction = secrets.token_bytes(12)
    packet = request(transaction)
    stream.send(struct.pack('!H', len(packet)) + packet)
    size = struct.unpack('!H', stream.recv(2))[0]
    require(20 <= size <= 2048, 'Invalid UoT datagram size')
    return mapped_address(stream.recv(size), transaction)


def probe(port, expected, target=None):
    require(os.getuid() != 0 and os.geteuid() != 0, 'Run as normal desktop user')
    require(type(port) is int and 1 <= port <= 65535, 'Invalid local port')
    expected = public_address(expected)
    if target is not None:
        target = public_address(target)
        require(target.version == 4, 'Expected a public IPv4 STUN target')
    # No resolver, socket fallback or external direct connect. The only
    # connection is created before sealing; no managed profile is touched.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(('127.0.0.1', port))
        require(sock.getpeername() == ('127.0.0.1', port), 'Unexpected TCP peer')
        seal_network()
        print('PASS: selected loopback TCP peer; seccomp rejects new IPv4/IPv6 UDP sockets',
              flush=True)
        stream = Stream(sock)
        connect_uot(stream, target)
        answers = (exchange(stream), exchange(stream))
        print('PASS: two validated external STUN transactions through UoT v2', flush=True)
        require(all(answer == expected for answer in answers),
                'STUN mapped IP differs from SOCKS HTTPS exit; review upstream routing')
        print('PASS: both STUN mapped IPs match SOCKS HTTPS exit', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--expected-ip', required=True, help='HTTPS exit IP from the same SOCKS5 listener')
    parser.add_argument('--stun-ip', help='Optional exact public IPv4 target from protected DNS')
    args = parser.parse_args()
    probe(args.port, args.expected_ip, args.stun_ip)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit('ERROR: ' + str(exc)) from None
