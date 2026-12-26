"""HTTP/3 diagnostic logic, with no host or network changes."""
import struct
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from experiments.udp import check_quic as q

GOOD2 = dict(curl=0, http='2', status='200', dns=True)
GOOD3 = dict(curl=0, http='3', status='200', dns=True)
TIMEOUT = dict(curl=28, http='0', status='000', dns=False)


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
                q.check(Path('/project'), 'udp', 'tcp')
            snap.assert_not_called()
        with patch.object(q.os, 'getuid', return_value=1000), patch.object(q.os, 'geteuid', return_value=1000), \
                patch.object(q, 'curl_supports_http3', return_value=True), patch.object(q.live, 'snapshot'), \
                patch.object(q.live, 'read_json', return_value={'dns': {}}), patch.object(q.live, 'run_in_namespace') as run:
            with self.assertRaisesRegex(RuntimeError, 'Cloudflare preset'):
                q.check(Path('/project'), 'udp', 'tcp')
            run.assert_not_called()

    def test_wrong_identity_never_requests(self):
        with patch.object(q.runpy, 'run_path', return_value={'verify_probe_identity': lambda n: None}), \
                patch.object(q.socket, 'if_nameindex', return_value=[(1, 'lo'), (2, 'eth0')]), \
                patch.object(q, 'request') as run:
            with self.assertRaisesRegex(RuntimeError, 'Unexpected namespace'):
                q.child('h3', 'net:[123]')
            run.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
