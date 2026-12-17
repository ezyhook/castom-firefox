"""Unprivileged lab-only nonce echo and datagram verification."""

import errno
import ipaddress
import os
from pathlib import Path
import secrets
import selectors
import socket
import sys

TARGETS = ('198.18.0.42', '2001:db8:42::42')
PORT = 19042
DENIED_PORT = PORT + 1
PREFIX = b'CASTOM-UDP-LAB:'
REPLY = b'CASTOM-UDP-ACK:'
BLOCKED = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN,
           errno.EACCES, errno.EPERM, errno.ECONNREFUSED, errno.ECONNRESET}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_identity(expected):
    require(os.getuid() != 0 and os.readlink('/proc/self/ns/net') == expected,
            'Unexpected probe namespace or UID')
    info = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
                if ':' in line)
    require(all(int(info[k], 16) == 0 for k in ('CapEff', 'CapPrm', 'CapBnd', 'CapInh', 'CapAmb'))
            and info['NoNewPrivs'].strip() == '1', 'Unexpected probe privileges')


def family(address):
    return socket.AF_INET if ipaddress.ip_address(address).version == 4 else socket.AF_INET6


def serve():
    # The second port is deliberately live: a rejected probe cannot pass
    # merely because there was no listening UDP receiver on the wrong port.
    with selectors.DefaultSelector() as selector:
        sockets = []
        try:
            for target in TARGETS:
                for port in (PORT, DENIED_PORT):
                    sock = socket.socket(family(target), socket.SOCK_DGRAM)
                    sockets.append(sock)
                    sock.bind((target, port))
                    selector.register(sock, selectors.EVENT_READ)
            print('PASS: controlled IPv4 and IPv6 echo receivers listening', flush=True)
            while True:
                for key, _ in selector.select():
                    data, peer = key.fileobj.recvfrom(2048)
                    if data.startswith(PREFIX) and 16 <= len(data) <= 1024:
                        key.fileobj.sendto(REPLY + data, peer)
        finally:
            for sock in sockets:
                sock.close()


def exchange(target, port, expected):
    require(target in TARGETS and port in (PORT, DENIED_PORT), 'Unexpected lab destination')
    with socket.socket(family(target), socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        payload = PREFIX + secrets.token_bytes(32)
        try:
            sock.connect((target, port))
            sock.sendall(payload)
            actual = sock.recv(2048)
        except TimeoutError:
            if expected == 'blocked':
                return 0
            return 2  # A bounded readiness retry, not a generic test failure.
        except OSError as exc:
            if exc.errno not in BLOCKED:
                raise
            if expected == 'blocked':
                return 0
            return 2
        require(actual == REPLY + payload, 'Unexpected UDP reply')
        require(expected == 'reply', 'Unexpected UDP delivery during blocked test')
        # A second datagram on the same socket verifies framing and reuse.
        payload = PREFIX + secrets.token_bytes(768)
        sock.sendall(payload)
        require(sock.recv(2048) == REPLY + payload, 'Second UDP reply mismatch')
        return 0


def main():
    if len(sys.argv) not in (3, 5):
        raise SystemExit('Invalid packet arguments')
    expected_net, operation = sys.argv[1:3]
    verify_identity(expected_net)
    if operation == 'serve' and len(sys.argv) == 3:
        serve()
    elif operation in ('reply', 'blocked') and len(sys.argv) == 5:
        raise SystemExit(exchange(sys.argv[3], int(sys.argv[4]), operation))
    else:
        raise SystemExit('Invalid packet operation')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit('FAIL: ' + str(exc)) from None
