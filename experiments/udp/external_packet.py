"""Small unprivileged datagram probe inside the disposable TUN namespace."""
import errno
import ipaddress
from pathlib import Path
import secrets
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from packet import verify_identity, BLOCKED
from probe_upstream import request, mapped_address, public_address, STUN_PORT, require


def exchange(target, expected, operation):
    require(public_address(target).version == 4, 'Expected a public IPv4 target')
    expected = public_address(expected)
    require(operation in ('reply', 'blocked', 'no-route'), 'Invalid operation')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        for _ in range(2 if operation == 'reply' else 1):
            transaction = secrets.token_bytes(12)
            try:
                sock.connect((target, STUN_PORT))
                sock.sendall(request(transaction))
                require(operation != 'no-route', 'UDP send accepted without TUN')
                reply = sock.recv(2048)
            except TimeoutError:
                if operation == 'no-route':
                    raise ValueError('Expected immediate route rejection without TUN')
                return 0 if operation == 'blocked' else 2
            except OSError as exc:
                if operation == 'no-route':
                    require(exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH,
                                          errno.ENETDOWN, errno.EPERM, errno.EACCES),
                            'Unexpected no-route error')
                    return 0
                if exc.errno not in BLOCKED:
                    raise
                return 0 if operation == 'blocked' else 2
            require(operation == 'reply', 'Unexpected UDP delivery while blocked')
            require(mapped_address(reply, transaction) == expected,
                    'STUN mapped IP differs from SOCKS HTTPS exit')
    return 0


if __name__ == '__main__':
    try:
        require(len(sys.argv) == 5, 'Invalid packet arguments')
        verify_identity(sys.argv[1])
        raise SystemExit(exchange(sys.argv[3], sys.argv[4], sys.argv[2]))
    except (ValueError, OSError) as exc:
        raise SystemExit('FAIL: ' + str(exc)) from None
