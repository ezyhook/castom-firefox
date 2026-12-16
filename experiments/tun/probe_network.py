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


def dns_address():
    ident = secrets.randbelow(65536)
    question = b''.join(bytes([len(part)]) + part.encode()
                        for part in TARGET.split('.')) + b'\x00\x00\x01\x00\x01'
    query = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(12)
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


def curl_args(mode, address=None):
    args = ['/usr/bin/curl', '-q', '--ipv4', '--proto', '=https',
            '--fail', '--silent', '--show-error', '--max-time', '20',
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


def exit_ip(mode, address=None):
    value = subprocess.check_output(curl_args(mode, address),
                                    text=True, timeout=25).strip()
    return str(ipaddress.IPv4Address(value))


def blocked():
    errors = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN,
              errno.EPERM, errno.EACCES}
    for family, address in [(socket.AF_INET, '1.1.1.1'),
                            (socket.AF_INET6, '2606:4700:4700::1111')]:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            try:
                sock.connect((address, 443))
            except OSError as exc:
                if exc.errno not in errors:
                    raise
            else:
                raise ValueError('Direct TCP connection unexpectedly succeeded')
    return 'PASS: IPv4 and IPv6 TCP rejected without TUN'


if __name__ == '__main__':
    mode, *args = sys.argv[1:]
    if mode == 'blocked' and not args:
        print(blocked())
    elif mode == 'dns' and not args:
        print(dns_address())
    else:
        print(exit_ip(mode, *args))
