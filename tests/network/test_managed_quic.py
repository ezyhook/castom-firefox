"""HTTP/3 diagnostic logic, with no host or network changes."""
import struct
import subprocess
import hashlib
import io
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from types import SimpleNamespace

from experiments.udp import check_quic as q

GOOD2 = dict(curl=0, http='2', status='200', dns=True)
GOOD3 = dict(curl=0, http='3', status='200', dns=True)
TIMEOUT = dict(curl=28, http='0', status='000', dns=False)
DIGEST = 'a' * 64
TRACE2 = b'h=cloudflare-dns.com\nip=8.8.8.8\nhttp=http/2\nvisit_scheme=https\n'
TRACE3 = TRACE2.replace(b'http/2', b'http/3')
ATTEMPT = b'INFO outbound/direct[probe]: outbound packet connection to cloudflare-dns.com:443\n'
H2 = q.trace_result('h2', '8.8.8.8')
H3 = q.trace_result('h3', '8.8.8.8')
NO_RESPONSE = q.trace_result('no-response')


class ManagedQuic(unittest.TestCase):
    def test_numeric_pinned_tls_request_without_http_fallback(self):
        query = b'\x11\x22' + struct.pack('!5H', 0x0100, 1, 0, 0, 0) + b'\x07example\x03com\x00\x00\x01\x00\x01'
        # Valid response with an A record.
        reply = query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + query[12:]
        reply += b'\xc0\x0c' + struct.pack('!2HIH4B', 1, 1, 60, 4, 192, 0, 2, 1)
        for mode, version, expected in [('h2', '2', GOOD2), ('h3', '3', GOOD3)]:
            result = SimpleNamespace(returncode=0, stdout=reply + f'\n{version}\t200\tapplication/dns-message'.encode())
            with patch.object(q, 'dns_query', return_value=query), patch.object(q.subprocess, 'run', return_value=result) as run:
                self.assertEqual(q.request(mode), expected)
                args = run.call_args.args[0]
                self.assertEqual(args[:2], ['/usr/bin/curl', '-q'])
                self.assertIn('--ipv4', args)
                self.assertEqual(args[args.index('--proxy')+1], '')
                self.assertEqual(args[args.index('--noproxy')+1], '*')
                self.assertEqual(args[args.index('--resolve')+1], 'cloudflare-dns.com:443:1.1.1.1')
                self.assertIn('--http3-only' if mode == 'h3' else '--http2', args)
                self.assertNotIn('--http3', args)
                self.assertNotIn('--insecure', args)
                self.assertNotIn('--location', args)
                self.assertEqual(run.call_args.kwargs['input'], query)
                self.assertEqual(run.call_args.kwargs['env'], q.ENV)
                self.assertEqual(args[-1], 'https://cloudflare-dns.com/dns-query')

    def test_response_metadata_and_dns_are_both_required(self):
        result = SimpleNamespace(returncode=0, stdout=b'invalid\n3\t200\tapplication/dns-message')
        with patch.object(q.subprocess, 'run', return_value=result):
            self.assertFalse(q.request('h3')['dns'])
        result.returncode = 28
        result.stdout = b'\n0\t000\t'
        with patch.object(q.subprocess, 'run', return_value=result):
            self.assertEqual(q.request('h3'), TIMEOUT)

    def test_order_and_control(self):
        results = [GOOD2, GOOD2, GOOD3, TIMEOUT, GOOD3, GOOD2]
        with patch.object(q, 'request', side_effect=results) as run:
            self.assertEqual(q.check_transports(lambda name, mode: q.request(mode), 'udp', 'tcp'), 28)
            self.assertEqual([x.args[0] for x in run.call_args_list], ['h2', 'h2', 'h3', 'h3', 'h3', 'h2'])

    def test_http2_fallback_and_invalid_dns_do_not_pass_positive(self):
        for result in (GOOD2, TIMEOUT, dict(GOOD3, dns=False)):
            with self.subTest(result=result), patch.object(q, 'request', side_effect=[GOOD2, GOOD2, result]) as run:
                with self.assertRaises(q.Inconclusive):
                    q.check_transports(lambda name, mode: q.request(mode), 'udp', 'tcp')
                self.assertEqual(run.call_count, 3)

    def test_control_negotiation_is_failure_even_if_dns_invalid(self):
        for result in (GOOD3, dict(GOOD3, curl=22, status='403', dns=False)):
            with patch.object(q, 'request', side_effect=[GOOD2, GOOD2, GOOD3, result]):
                with self.assertRaisesRegex(RuntimeError, 'unexpectedly negotiated HTTP/3'):
                    q.check_transports(lambda name, mode: q.request(mode), 'udp', 'tcp')

    def test_control_tool_errors_and_lost_positive_are_inconclusive(self):
        for results in ([GOOD2, GOOD2, GOOD3, dict(TIMEOUT, curl=2)],
                        [GOOD2, GOOD2, GOOD3, TIMEOUT, TIMEOUT],
                        [GOOD2, GOOD2, GOOD3, TIMEOUT, GOOD3, TIMEOUT]):
            with patch.object(q, 'request', side_effect=results):
                with self.assertRaises(q.Inconclusive):
                    q.check_transports(lambda name, mode: q.request(mode), 'udp', 'tcp')

    def test_missing_curl_http3_and_wrong_dns_stop_before_probe(self):
        with patch.object(q.os, 'getuid', return_value=1000), patch.object(q.os, 'geteuid', return_value=1000), \
                patch.object(q, 'curl_supports_http3', return_value=False), patch.object(q.live, 'snapshot') as snap:
            with self.assertRaises(q.Inconclusive):
                q.check(Path('/project'), 'udp', 'tcp', engine='curl')
            snap.assert_not_called()
        with patch.object(q.os, 'getuid', return_value=1000), patch.object(q.os, 'geteuid', return_value=1000), \
                patch.object(q, 'curl_supports_http3', return_value=True), patch.object(q.live, 'snapshot'), \
                patch.object(q.live, 'read_json', return_value={'dns': {}}), patch.object(q.live, 'run_in_namespace') as run:
            with self.assertRaisesRegex(RuntimeError, 'Cloudflare preset'):
                q.check(Path('/project'), 'udp', 'tcp')
            run.assert_not_called()

    def test_singbox_fetch_uses_only_reviewed_binary_and_pinned_config(self):
        response = SimpleNamespace(returncode=0, stdout=TRACE3, stderr=ATTEMPT)
        with patch.object(q, 'verify_binary') as verify, patch.object(q.subprocess, 'run', return_value=response) as run:
            self.assertEqual(q.singbox_trace(DIGEST), H3)
            verify.assert_called_once_with(DIGEST)
            self.assertEqual(run.call_args.args[0], [str(q.SING_BOX), '--disable-color',
                '--config', 'stdin', 'tools', 'fetch', '--outbound', 'probe',
                'http3://cloudflare-dns.com/cdn-cgi/trace'])
            self.assertEqual(run.call_args.kwargs['env'], q.ENV)
            config = q.json.loads(run.call_args.kwargs['input'])
            self.assertNotIn('inbounds', config)
            self.assertNotIn('experimental', config)
            self.assertEqual(config['dns']['servers'], [{'type': 'hosts', 'tag': 'pinned',
                'path': ['/dev/null'], 'predefined': {'cloudflare-dns.com': ['1.1.1.1']}}])
            self.assertEqual(config['dns']['final'], 'pinned')
            self.assertEqual(config['outbounds'], [{'type': 'direct', 'tag': 'probe',
                'domain_resolver': 'pinned'}])

    def test_trace_requires_host_protocol_tls_and_ipv4(self):
        self.assertEqual(q.trace_ip(TRACE3, 'http/3'), '8.8.8.8')
        for invalid in (TRACE2, TRACE3 + b'http=http/3\n',
                        TRACE3.replace(b'cloudflare-dns.com', b'example.com'),
                        TRACE3.replace(b'https', b'http'),
                        TRACE3.replace(b'8.8.8.8', b'::1')):
            with self.subTest(invalid=invalid):
                self.assertIsNone(q.trace_ip(invalid, 'http/3'))
        response = SimpleNamespace(returncode=0, stdout=TRACE2 + b'\n2\t200')
        with patch.object(q.subprocess, 'run', return_value=response) as run:
            self.assertEqual(q.curl_trace(), H2)
            args = run.call_args.args[0]
            self.assertIn('--http2', args)
            self.assertEqual(args[args.index('--resolve') + 1], 'cloudflare-dns.com:443:1.1.1.1')
            self.assertNotIn('--location', args)
            response.stdout = TRACE2 + b'\n1.1\t200'
            self.assertEqual(q.curl_trace(), q.trace_result('unexpected'))

    def test_fetch_errors_and_partial_response_are_distinct(self):
        for out, err, rc, expected in (
                (b'', ATTEMPT + b'connection refused', 1, 'no-response'),
                (b'', ATTEMPT + b'x509: certificate invalid', 1, 'unexpected'),
                (b'', b'unknown command', 1, 'unexpected'),
                (b'error page', ATTEMPT, 0, 'response'),
                (b'partial HTTP body', ATTEMPT, 1, 'response')):
            with self.subTest(rc=rc, expected=expected), patch.object(q, 'verify_binary'), \
                    patch.object(q.subprocess, 'run', return_value=SimpleNamespace(
                        returncode=rc, stdout=out, stderr=err)):
                self.assertEqual(q.singbox_trace(DIGEST), q.trace_result(expected))
        for out, err, expected in ((None, ATTEMPT, 'no-response'),
                                   (None, b'not started', 'unexpected'),
                                   (b'partial', ATTEMPT, 'response')):
            with patch.object(q, 'verify_binary'), patch.object(q.subprocess, 'run',
                    side_effect=subprocess.TimeoutExpired('fetch', 14, output=out, stderr=err)):
                self.assertEqual(q.singbox_trace(DIGEST), q.trace_result(expected))

    def test_trace_sequence_and_exit_matching(self):
        results = [H2, H2, H3, NO_RESPONSE, H3, H2]
        with patch.object(q, 'curl_trace', side_effect=results) as run:
            q.check_trace_transports(lambda name, mode: q.curl_trace(name, mode), 'udp', 'tcp')
            self.assertEqual([x.args for x in run.call_args_list],
                [('udp', 'h2'), ('tcp', 'h2'), ('udp', 'h3'), ('tcp', 'h3'),
                 ('udp', 'h3'), ('tcp', 'h2')])
        for changed in (q.trace_result('h3', '9.9.9.9'), q.trace_result('unexpected')):
            with patch.object(q, 'curl_trace', side_effect=[H2, H2, changed]):
                with self.assertRaises(q.Inconclusive):
                    q.check_trace_transports(lambda *args: q.curl_trace(), 'udp', 'tcp')
        for negative in (H3, q.trace_result('response')):
            with patch.object(q, 'curl_trace', side_effect=[H2, H2, H3, negative]):
                with self.assertRaisesRegex(RuntimeError, 'unexpectedly received'):
                    q.check_trace_transports(lambda *args: q.curl_trace(), 'udp', 'tcp')
        with patch.object(q, 'curl_trace', side_effect=[H2, H2, H3, q.trace_result('unexpected')]):
            with self.assertRaises(q.Inconclusive):
                q.check_trace_transports(lambda *args: q.curl_trace(), 'udp', 'tcp')

    def test_only_reviewed_quic_builds_are_used(self):
        for version, tags in (('1.14.9', 'with_quic,with_gvisor'), ('1.14.9', 'with_gvisor'),
                              ('1.15.0', 'with_quic')):
            result = SimpleNamespace(stdout=f'sing-box version {version}\nTags: {tags}\n'.encode())
            with patch.object(q, 'authorized_digest', return_value=DIGEST), \
                    patch.object(q, 'verify_binary') as verify, patch.object(q.subprocess, 'run', return_value=result):
                if version == '1.14.9' and 'with_quic' in tags:
                    self.assertEqual(q.singbox_identity(Path('/cli')), (DIGEST, version))
                else:
                    with self.assertRaises(q.Inconclusive):
                        q.singbox_identity(Path('/cli'))
                verify.assert_called_once_with(DIGEST)

    def test_binary_identity_denies_wrong_owner_permissions_or_digest(self):
        blob = b'protected binary'
        digest = hashlib.sha256(blob).hexdigest()
        binary = MagicMock()
        binary.is_symlink.return_value = False
        binary.stat.return_value = SimpleNamespace(st_mode=0o100755, st_uid=0)
        binary.open.side_effect = lambda *args: io.BytesIO(blob)
        with patch.object(q, 'SING_BOX', binary):
            q.verify_binary(digest)
            with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
                q.verify_binary(DIGEST)
            for mode, uid in ((0o100775, 0), (0o100755, 1000)):
                binary.stat.return_value = SimpleNamespace(st_mode=mode, st_uid=uid)
                with self.assertRaisesRegex(RuntimeError, 'ownership or permissions'):
                    q.verify_binary(digest)

    def test_trace_child_verifies_namespace_before_any_network_request(self):
        with patch.object(q, 'verify_namespace', side_effect=RuntimeError('wrong namespace')), \
                patch.object(q, 'singbox_trace') as fetch, patch.object(q, 'curl_trace') as curl:
            for mode in ('h2', 'h3'):
                with self.assertRaisesRegex(RuntimeError, 'wrong namespace'):
                    q.trace_child(mode, DIGEST, 'net:[1]')
            fetch.assert_not_called()
            curl.assert_not_called()

    def test_auto_selects_singbox_only_when_curl_lacks_feature(self):
        def snapshot(cli, name, mode):
            return (name, f'net:[{1 if name == "udp" else 2}]', 110, 111)
        samples = [H2, H2, H3, NO_RESPONSE, H3, H2]
        with patch.object(q.os, 'getuid', return_value=1000), patch.object(q.os, 'geteuid', return_value=1000), \
                patch.object(q, 'curl_supports_http3', return_value=False), \
                patch.object(q, 'singbox_identity', return_value=(DIGEST, '1.14.9')), \
                patch.object(q, 'authorized_digest', return_value=DIGEST), patch.object(q, 'verify_binary'), \
                patch.object(q.live, 'snapshot', side_effect=snapshot), \
                patch.object(q.live, 'read_json', return_value={'dns': q.DNS}), \
                patch.object(q.live, 'run_in_namespace', side_effect=samples) as run:
            q.check(Path('/project'), 'udp', 'tcp')
            self.assertEqual([call.args[-3:] for call in run.call_args_list],
                [('--trace', mode, DIGEST) for mode in ('h2', 'h2', 'h3', 'h3', 'h3', 'h2')])
        with patch.object(q.os, 'getuid', return_value=1000), patch.object(q.os, 'geteuid', return_value=1000), \
                patch.object(q, 'curl_supports_http3', return_value=True), patch.object(q, 'singbox_identity') as fallback, \
                patch.object(q.live, 'snapshot', side_effect=snapshot), \
                patch.object(q.live, 'read_json', return_value={'dns': q.DNS}), \
                patch.object(q.live, 'run_in_namespace', return_value=TIMEOUT):
            with self.assertRaises(q.Inconclusive):
                q.check(Path('/project'), 'udp', 'tcp')
            fallback.assert_not_called()

    def test_wrong_identity_never_requests(self):
        with patch.object(q.runpy, 'run_path', return_value={'verify_probe_identity': lambda n: None}), \
                patch.object(q.socket, 'if_nameindex', return_value=[(1, 'lo'), (2, 'eth0')]), \
                patch.object(q, 'request') as run:
            with self.assertRaisesRegex(RuntimeError, 'Unexpected namespace'):
                q.child('h3', 'net:[123]')
            run.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
