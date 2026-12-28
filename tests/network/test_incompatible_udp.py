"""Loopback-only tests for the disposable managed refusal check."""
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from experiments.udp import check_incompatible as probe
from tests.runtime.test_mount_aliases import D


def authenticate(endpoint):
    sock = socket.create_connection((probe.LOCAL, endpoint['port']), timeout=2)
    stream = probe.Stream(sock, seconds=2)
    stream.send(b'\x05\x02\x00\x02')
    assert stream.recv(2) == b'\x05\x02'
    auth = bytearray([1])
    for key in ('user', 'password'):
        part = endpoint['credentials'][key].encode()
        auth.extend(bytes([len(part)]) + part)
    stream.send(auth)
    assert stream.recv(2) == b'\x01\x00'
    return sock


class Incompatible(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name)
        self.status = dict(upstream=1099, upstream_ip=probe.LOCAL, protocol='SOCKS5',
                           dns=D._dns.PRESETS['Cloudflare'])
        self.names = []
        self.reason = probe.REFUSAL
        self.request = b'\x05\x01\x00' + probe.domain_address(probe.MAGIC, 0)
        env = patch.dict(probe.os.environ, WAYLAND_DISPLAY='wayland-0')
        env.start()
        self.addCleanup(env.stop)
        run = patch.object(probe.subprocess, 'run')
        self.run = run.start()
        self.addCleanup(run.stop)

    def call(self, op, **args):
        if op == 'status':
            self.assertEqual(args, dict(name='udp-test'))
            return self.status
        self.names.append(args['name'])
        self.assertRegex(args['name'], r'^uot-[a-f0-9]{12}$')
        if op == 'idle':
            return 'PASS: idle'
        self.assertEqual(D.validate(dict(op=op, **args)), ('start', args['name']))
        self.assertEqual(args['udp_mode'], 'uot-v2')
        if self.request:
            with authenticate(args['endpoint']) as sock:
                sock.sendall(self.request)
                if self.request[1] == 1:
                    self.assertEqual(probe.Stream(sock).recv(10), b'\x05\x07\x00\x01' + bytes(6))
                else:
                    self.assertEqual(sock.recv(1), b'')
        if self.reason:
            raise ValueError(self.reason)

    def test_explicit_refusal_and_cleanup(self):
        probe.refuse(self.project, self.call, 'udp-test')
        self.assertEqual(self.names, [self.names[0]] * 3)
        paths = [call.args[0][-1] for call in self.run.call_args_list]
        self.assertEqual(paths, [prefix + self.names[0] for prefix in
                         ('/run/netns/castom-firefox4-', '/run/castom-firefoxd/runs/',
                          '/sys/fs/bpf/castom_firefoxd/')] * 2)

    def test_no_false_pass_on_timeout_or_native_request(self):
        for self.request in (None, b'\x05\x03\x00\x01'):
            with self.assertRaisesRegex(RuntimeError, 'Missing explicit'):
                probe.refuse(self.project, self.call, 'udp-test')

    def test_wrong_failure_or_success_is_fatal(self):
        for self.reason in ('Protected TUN readiness failed', None):
            with self.assertRaises(RuntimeError):
                probe.refuse(self.project, self.call, 'udp-test')
        self.assertEqual(self.run.call_count, 12)

    def test_refuse_nonlocal_or_managed_peer(self):
        for change in (dict(upstream_ip='192.0.2.1'), dict(protocol='HTTP'), dict(upstream=1104)):
            with patch.dict(self.status, change), self.assertRaises(RuntimeError):
                probe.refuse(self.project, self.call, 'udp-test')
        self.run.assert_not_called()

    def test_cleanup_error_cannot_pass_and_original_sessions_are_rechecked(self):
        error = probe.subprocess.CalledProcessError(1, ['test'])
        self.run.side_effect = [None] * 5 + [error]
        with patch.object(probe.live, 'check', return_value=['a', 'b']) as live:
            with self.assertRaises(probe.subprocess.CalledProcessError):
                probe.compare(self.project, self.call, 'udp-test', 'release-test')
            self.assertEqual(live.call_count, 2)

    def test_changed_session_cannot_pass(self):
        with patch.object(probe.live, 'check', side_effect=[['a', 'b'], ['a', 'c']]):
            with self.assertRaisesRegex(RuntimeError, 'Existing session changed'):
                probe.compare(self.project, self.call, 'udp-test', 'release-test')

    def test_collision_prevents_start(self):
        (self.project / 'data/profiles/uot-0123456789ab').mkdir(parents=True)
        with patch.object(probe.secrets, 'token_hex', return_value='0123456789ab'):
            with self.assertRaisesRegex(RuntimeError, 'identity occupied'):
                probe.refuse(self.project, self.call, 'udp-test')
        self.assertEqual(self.names, [])

    def test_tcp_path_only_dials_the_given_loopback_peer(self):
        target = b'\x05\x01\x00\x01\x01\x01\x01\x01\x01\xbb'
        with socket.socket() as upstream:
            upstream.bind((probe.LOCAL, 0))
            upstream.listen(1)
            upstream.settimeout(2)
            with probe.tcp_only(upstream.getsockname()[1]) as server:
                with authenticate(dict(port=server.server_address[1], credentials=server.secret)) as client:
                    client.sendall(target)
                    peer, _ = upstream.accept()
                    with peer:
                        stream = probe.Stream(peer, seconds=2)
                        self.assertEqual(stream.recv(3), b'\x05\x01\x00')
                        stream.send(b'\x05\x00')
                        self.assertEqual(stream.recv(10), target)
                        stream.send(b'reply')
                        self.assertEqual(probe.Stream(client).recv(5), b'reply')
                        client.sendall(b'data')
                        self.assertEqual(stream.recv(4), b'data')
                self.assertFalse(server.rejected.is_set() or server.unexpected.is_set())


if __name__ == '__main__':
    unittest.main()
