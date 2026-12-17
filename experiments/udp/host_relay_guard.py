"""Credential-loaded unprivileged host relay gate; never a root executable."""
import errno
import os
from pathlib import Path
import socket
import sys
import time


def require(ok, message):
    if not ok:
        raise ValueError(message)


def connect(family, kind, address, send=False):
    with socket.socket(family, kind) as sock:
        sock.settimeout(3)
        if send:
            sock.sendto(b'lab-denial-test', address)
        else:
            sock.connect(address)


def denied(operation):
    try:
        operation()
    except OSError as exc:
        require(exc.errno == errno.EPERM, 'Expected kernel EPERM: ' + str(exc))
    else:
        raise ValueError('Forbidden socket operation allowed')


def checks(port):
    for family, address in ((socket.AF_INET, '127.0.0.1'),
                            (socket.AF_INET6, '::1')):
        for send in (False, True):
            denied(lambda: connect(family, socket.SOCK_DGRAM, (address, port), send))
    for family, address, wrong in ((socket.AF_INET, '127.0.0.1', port+1 if port<65535 else port-1),
                                   (socket.AF_INET, '127.0.0.2', port),
                                   (socket.AF_INET, '192.0.2.1', port),
                                   (socket.AF_INET6, '::1', port)):
        denied(lambda: connect(family, socket.SOCK_STREAM, (address, wrong)))
    connect(socket.AF_INET, socket.SOCK_STREAM, ('127.0.0.1', port))


def main():
    require(len(sys.argv)==4 and os.getuid()!=0,'Invalid host relay identity')
    gate, relay, port = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
    require(1<=port<=65535,'Invalid host relay port')
    deadline = time.monotonic()+30
    while not gate.is_file():
        require(time.monotonic()<deadline,'BPF gate timeout')
        time.sleep(.1)
    checks(port)
    print('PASS: host relay BPF allows selected TCP endpoint only; all direct UDP denied',flush=True)
    os.execv('/usr/bin/socat',['/usr/bin/socat','UNIX-LISTEN:'+str(relay)+',fork,mode=0600',
                             'TCP4:127.0.0.1:'+str(port)])


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as exc:
        raise SystemExit('FAIL: '+str(exc)) from None
