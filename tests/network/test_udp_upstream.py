"""Wire-format, response validation and one-way seccomp regression tests."""

import importlib.util
import ipaddress
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2]/'experiments/udp/probe_upstream.py'
spec = importlib.util.spec_from_file_location('upstream', SOURCE)
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


def response(transaction, address='8.8.8.8'):
    ip = ipaddress.ip_address(address)
    mask = struct.pack('!I', P.COOKIE) + transaction
    value = struct.pack('!BBH', 0, 1 if ip.version == 4 else 2, 12345 ^ (P.COOKIE>>16))
    value += bytes(a ^ b for a, b in zip(ip.packed, mask))
    attr = struct.pack('!HH', 0x0020, len(value)) + value
    return struct.pack('!HHI12s', 0x0101, len(attr), P.COOKIE, transaction) + attr


class FakeStream:
    def __init__(self, data):
        self.data = data
        self.sent = []
    def send(self, data):
        self.sent.append(data)
    def recv(self, size):
        assert len(self.data) >= size
        result, self.data = self.data[:size], self.data[size:]
        return result


class Upstream(unittest.TestCase):
    def test_exact_socks_connect_and_uot_connected_mode(self):
        stream = FakeStream(b'\x05\x00\x05\x00\x00\x01' + b'\x00'*6)
        P.connect_uot(stream)
        self.assertEqual(stream.sent, [
            b'\x05\x01\x00',
            b'\x05\x01\x00\x03\x17sp.v2.udp-over-tcp.arpa\x00\x00',
            b'\x01\x03\x13stun.cloudflare.com\x0d\x96',
        ])
        self.assertEqual(stream.data, b'')

    def test_exact_numeric_stun_destination(self):
        stream = FakeStream(b'\x05\x00\x05\x00\x00\x01' + b'\x00'*6)
        P.connect_uot(stream,'8.8.8.8')
        self.assertEqual(stream.sent[-1],b'\x01\x01\x08\x08\x08\x08\x0d\x96')

    def test_refused_handshake_does_not_send_datagrams(self):
        for data in (b'\x05\x02', b'\x05\x00\x05\x05\x00\x01'):
            with self.subTest(data=data):
                stream = FakeStream(data)
                with self.assertRaises(ValueError):
                    P.connect_uot(stream)
                self.assertLessEqual(len(stream.sent), 2)

    def test_ipv4_and_ipv6_binding_reply(self):
        tx = b'a'*12
        for ip in ('8.8.8.8', '2606:4700:4700::1111'):
            self.assertEqual(P.mapped_address(response(tx, ip), tx), ipaddress.ip_address(ip))

    def test_reject_stale_private_or_malformed_reply(self):
        tx = b'a'*12
        reply = response(tx)
        for data in (response(b'b'*12), response(tx, '127.0.0.1'),
                     response(tx, '224.0.0.1'), reply[:-1], reply+b'\x00',
                     b'\x01\x11'+reply[2:], reply[:20]):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    P.mapped_address(data, tx)

    def test_distinct_transactions_and_framing(self):
        ids = (b'a'*12, b'b'*12)
        replies = [response(tx) for tx in ids]
        stream = FakeStream(b''.join(struct.pack('!H', len(r))+r for r in replies))
        with patch.object(P.secrets, 'token_bytes', side_effect=ids):
            self.assertEqual(P.exchange(stream), P.public_address('8.8.8.8'))
            self.assertEqual(P.exchange(stream), P.public_address('8.8.8.8'))
        self.assertEqual(stream.sent, [b'\x00\x14'+P.request(tx) for tx in ids])
        with self.assertRaises(ValueError):
            P.exchange(FakeStream(b'\xff\xff'))

    def test_stream_handles_partial_read_and_eof(self):
        a,b = socket.socketpair()
        with a,b:
            b.sendall(b'ab')
            b.shutdown(socket.SHUT_WR)
            stream = P.Stream(a)
            self.assertEqual(stream.recv(2), b'ab')
            with self.assertRaisesRegex(ValueError, 'closed'):
                stream.recv(1)

    @unittest.skipIf(os.getuid()==0, 'CLI requires a non-root desktop user')
    def test_complete_cli_with_local_protocol_peer(self):
        # The fake peer tests the actual CLI, framing and seccomp. It is not
        # evidence of an external UDP receiver or the selected sing-box.
        for expected, rc in (('8.8.8.8', 0), ('1.1.1.1', 1)):
            with self.subTest(expected=expected), socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                listener.bind(('127.0.0.1',0))
                listener.listen(1)
                listener.settimeout(8)
                port=listener.getsockname()[1]
                observed=[]
                errors=[]
                def peer():
                    try:
                        conn,_=listener.accept()
                        with conn:
                            stream=P.Stream(conn,10)
                            assert stream.recv(3)==b'\x05\x01\x00'
                            stream.send(b'\x05\x00')
                            connect=b'\x05\x01\x00'+P.domain_address(P.MAGIC,0)
                            assert stream.recv(len(connect))==connect
                            stream.send(b'\x05\x00\x00\x01'+b'\x00'*6)
                            header=b'\x01'+P.domain_address(P.STUN_HOST,P.STUN_PORT)
                            assert stream.recv(len(header))==header
                            for _ in range(2):
                                size=struct.unpack('!H',stream.recv(2))[0]
                                request=stream.recv(size)
                                tx=request[8:]
                                assert request==P.request(tx)
                                observed.append(tx)
                                reply=response(tx)
                                stream.send(struct.pack('!H',len(reply))+reply)
                    except Exception as exc:
                        errors.append(exc)
                worker=threading.Thread(target=peer,daemon=True)
                worker.start()
                result=subprocess.run([sys.executable,'-I','-B',str(SOURCE),
                                       '--port',str(port),'--expected-ip',expected],
                                      capture_output=True,text=True,timeout=15)
                worker.join(timeout=10)
                self.assertFalse(worker.is_alive())
                self.assertFalse(errors,errors)
                self.assertEqual(len(set(observed)),2)
                self.assertEqual(result.returncode,rc,result.stderr)
                self.assertIn('two validated external STUN transactions',result.stdout)
                if rc:
                    self.assertIn('mapped IP differs',result.stderr)
                else:
                    self.assertIn('match SOCKS HTTPS exit',result.stdout)

    def test_seccomp_preserves_existing_stream_and_denies_new_tcp_and_udp(self):
        result = subprocess.run([sys.executable,'-I','-B','-c', '''
import importlib.util, socket, sys, errno
spec=importlib.util.spec_from_file_location('p',sys.argv[1])
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
a,b=socket.socketpair()
with a,b:
    p.seal_network()
    a.sendall(b'ok')
    assert b.recv(2)==b'ok'
    for family in (socket.AF_INET,socket.AF_INET6):
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            try: socket.socket(family,kind)
            except OSError as e: assert e.errno==errno.EPERM
            else: raise AssertionError('socket creation permitted')
''', str(SOURCE)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
