"""Run without privileges in the disposable namespace. No host DNS API."""
import errno
import ipaddress
import secrets
import socket
import struct
import subprocess
import sys

TARGET = 'api.ipify.org'
DNS = '172.29.150.2'


def dns_address(timeout=12):
    ident = secrets.randbelow(65536)
    question = b''.join(bytes([len(part)]) + part.encode()
                        for part in TARGET.split('.')) + b'\x00\x00\x01\x00\x01'
    query = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((DNS, 53))
        sock.sendall(query)
        packet = sock.recv(65535)
    if len(packet) < 12:
        raise ValueError('Short DNS reply')
    rid, flags, qd, an, _, _ = struct.unpack_from('!6H', packet)
    if rid != ident or flags & 0x820f != 0x8000 or qd != 1 or packet[12:12+len(question)] != question:
        raise ValueError('Invalid protected DNS reply')

    def name_end(offset):
        for _ in range(128):
            if offset >= len(packet):
                raise ValueError('Short DNS name')
            size = packet[offset]
            offset += 1
            if size == 0:
                return offset
            if size & 0xc0 == 0xc0 and offset < len(packet):
                return offset + 1
            if size > 63 or offset + size > len(packet):
                raise ValueError('Invalid DNS name')
            offset += size
        raise ValueError('DNS name too long')

    offset = 12 + len(question)
    for _ in range(an):
        offset = name_end(offset)
        if offset + 10 > len(packet):
            raise ValueError('Short DNS answer')
        kind, cls, _, length = struct.unpack_from('!HHIH', packet, offset)
        offset += 10
        if offset + length > len(packet):
            raise ValueError('Short DNS data')
        if kind == cls == 1 and length == 4:
            address = ipaddress.IPv4Address(packet[offset:offset+4])
            if not address.is_global or address.is_multicast:
                raise ValueError('Unexpected DNS address')
            return str(address)
        offset += length
    raise ValueError('No IPv4 answer from protected DNS')


def curl_args(mode, address=None, max_time=20):
    args = ['/usr/bin/curl', '-q', '--ipv4', '--proto', '=https',
            '--fail', '--silent', '--show-error', '--max-time', str(max_time),
            '--max-filesize', '128']
    if mode == 'socks' and address is None:
        args += ['--noproxy', '', '--socks5-hostname', '127.0.0.1:1080']
    elif mode in ('socks-ip', 'tun') and address is not None:
        address = ipaddress.IPv4Address(address)
        if not address.is_global or address.is_multicast:
            raise ValueError('Expected public DNS address')
        # Both tests use exactly the same numeric destination and TLS hostname.
        # SOCKS5 (not SOCKS5 hostname) honors curl's local address mapping.
        if mode == 'socks-ip':
            args += ['--noproxy', '', '--socks5', '127.0.0.1:1080']
        else:
            args += ['--noproxy', '*', '--proxy', '']
        args += ['--resolve', f'{TARGET}:443:{address}']
    else:
        raise ValueError('Invalid probe mode or destination')
    return args + ['https://' + TARGET]


def exit_ip(mode, address=None, max_time=20):
    value = subprocess.check_output(curl_args(mode, address, max_time),
                                    text=True, timeout=max_time+5).strip()
    return str(ipaddress.IPv4Address(value))


def readiness():
    # A bounded, real DNS + TLS request. Do not rely on log wording or an
    # interface's presence as evidence that the proxy transport is ready.
    return exit_ip('tun', dns_address(timeout=4), max_time=8)


def offline(address):
    args = curl_args('tun', address, max_time=8)
    args[-1:-1] = ['--output', '/dev/null', '--write-out',
                   '%{http_code} %{time_appconnect}']
    result = subprocess.run(args, text=True, capture_output=True, timeout=13)
    # A successful TLS handshake or any HTTP response is not a valid
    # negative result, even if curl later reports a read/write failure.
    try:
        code, tls_time = result.stdout.split()
        no_response = code == '000' and float(tls_time) == 0
    except ValueError:
        no_response = False
    if not no_response or result.returncode not in (7, 28, 35, 52, 55, 56):
        raise ValueError('HTTPS was not conclusively rejected; curl code '
                         +str(result.returncode))
    return 'PASS: new HTTPS request rejected with relay stopped'


def blocked():
    errors = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN,
              errno.EPERM, errno.EACCES}
    for family, address in [(socket.AF_INET, '1.1.1.1'),
                            (socket.AF_INET6, '2606:4700:4700::1111')]:
        for kind, port in [(socket.SOCK_STREAM,443),
                           (socket.SOCK_DGRAM,53),(socket.SOCK_DGRAM,443)]:
            with socket.socket(family, kind) as sock:
                sock.settimeout(4)
                try:
                    if kind == socket.SOCK_STREAM:
                        sock.connect((address, port))
                    else:
                        sock.sendto(b'\x00', (address, port))
                except OSError as exc:
                    if exc.errno not in errors:
                        raise
                else:
                    raise ValueError('Direct TCP/UDP egress unexpectedly accepted')
    return 'PASS: IPv4 and IPv6 TCP/UDP rejected without TUN'


if __name__ == '__main__':
    mode, *args = sys.argv[1:]
    if mode == 'blocked' and not args:
        print(blocked())
    elif mode == 'dns' and not args:
        print(dns_address())
    elif mode == 'ready' and not args:
        print(readiness())
    elif mode == 'offline' and len(args) == 1:
        print(offline(args[0]))
    else:
        print(exit_ip(mode, *args))
