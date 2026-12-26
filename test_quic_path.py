"""Source tests for the H3 DNS path comparison; no real network traffic."""
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from experiments.udp import check_quic_path as q

LOOKUP = b'DEBUG dns: lookup domain api.ipify.org\n'
SUCCESS = b'INFO dns: lookup succeed for api.ipify.org: 192.0.2.1\n'
ATTEMPT = b'INFO outbound/socks[protected-relay]: ' + q.UOT_DIAL + b'\n'
TIMEOUT = b'ERROR dns: lookup failed for api.ipify.org: timeout: no recent network activity\n'
DIGEST = 'a' * 64
A = '8.8.8.8'
B = '9.9.9.9'


def sample(outcome, ip=None):
    return dict(q.result(outcome, ip), mtu=1400)


class QuicPath(unittest.TestCase):
    def test_only_one_h3_resolver_with_pinned_tls_and_no_fallback(self):
        for path in ('tun', 'relay'):
            cfg = q.config(path)
            self.assertNotIn('inbounds', cfg)
            self.assertNotIn('experimental', cfg)
            self.assertTrue(cfg['dns']['disable_cache'])
            self.assertEqual(cfg['dns']['final'], q.RESOLVER_TAG)
            self.assertEqual(cfg['dns']['strategy'], 'ipv4_only')
            self.assertEqual(len(cfg['dns']['servers']), 1)
            resolver = cfg['dns']['servers'][0]
            self.assertEqual((resolver['type'], resolver['server'], resolver['server_port'],
                              resolver['path']), ('h3', '1.1.1.1', 443, '/dns-query'))
            self.assertEqual(resolver['tls'], {'enabled': True, 'server_name': 'cloudflare-dns.com',
                                               'insecure': False})
            self.assertEqual(cfg['outbounds'][0]['domain_resolver']['server'], q.RESOLVER_TAG)
            self.assertEqual(cfg['route']['final'], 'probe')
            if path == 'relay':
                self.assertEqual(resolver['detour'], q.RELAY_TAG)
                self.assertEqual(cfg['outbounds'][1], {
                    'type': 'socks', 'tag': q.RELAY_TAG, 'server': '127.0.0.1',
                    'server_port': 1080, 'version': '5',
                    'udp_over_tcp': {'enabled': True, 'version': 2}})
            else:
                self.assertNotIn('detour', resolver)
                self.assertEqual(len(cfg['outbounds']), 1)

    def test_fresh_dns_lookup_and_matching_valid_https_body_required(self):
        self.assertEqual(q.classify('tun', 0, A.encode(), LOOKUP + SUCCESS),
                         q.result('h3', A))
        self.assertEqual(q.classify('relay', 0, A.encode(), LOOKUP + ATTEMPT + SUCCESS),
                         q.result('h3', A))
        for path, code, body, logs in (
                ('tun', 0, A.encode(), LOOKUP),
                ('tun', 1, b'', SUCCESS),
                ('relay', 0, A.encode(), LOOKUP + SUCCESS),
                ('tun', 0, b'127.0.0.1', SUCCESS),
                ('tun', 0, b'', SUCCESS)):
            with self.subTest(path=path, code=code, body=body):
                self.assertEqual(q.classify(path, code, body, logs),
                                 q.result('dns-or-fetch-response'))

    def test_error_categories_do_not_turn_configuration_or_tls_failure_into_denial(self):
        self.assertEqual(q.classify('tun', 1, b'', TIMEOUT), q.result('no-dns-response'))
        self.assertEqual(q.classify('relay', 1, b'', ATTEMPT + TIMEOUT), q.result('no-dns-response'))
        self.assertEqual(q.classify('relay', 1, b'', TIMEOUT), q.result('no-confirmed-attempt'))
        self.assertEqual(q.classify('tun', 1, b'', b'FATAL: invalid config'), q.result('no-confirmed-attempt'))
        self.assertEqual(q.classify('tun', 1, b'', LOOKUP + b'x509: invalid certificate'),
                         q.result('tls-error'))
        self.assertEqual(q.classify('tun', 1, b'', LOOKUP + b'unexpected HTTP status'),
                         q.result('other-error'))
        self.assertEqual(q.classify('tun', None, None, LOOKUP, timed_out=True),
                         q.result('no-dns-response'))
        self.assertEqual(q.classify('tun', None, None, b'', timed_out=True),
                         q.result('no-confirmed-attempt'))

    def test_direct_path_paired_acceptance_and_no_relay_on_control(self):
        replies = [sample('h3', A), sample('no-dns-response'), sample('h3', A)]
        with patch.object(q, 'validate', side_effect=replies) as parse:
            self.assertTrue(q.compare(lambda n, p: (n, p), 'udp', 'tcp', A))
            self.assertEqual([x.args[0] for x in parse.call_args_list],
                             [('udp', 'tun'), ('tcp', 'tun'), ('udp', 'tun')])

    def test_relay_comparison_only_after_direct_unconfirmed(self):
        for relay in (sample('h3', A), sample('no-dns-response'),
                      sample('no-confirmed-attempt'), sample('dns-or-fetch-response')):
            with patch.object(q, 'validate', side_effect=[sample('no-dns-response'), relay]) as parse:
                self.assertFalse(q.compare(lambda n, p: (n, p), 'udp', 'tcp', A))
                self.assertEqual([x.args[0] for x in parse.call_args_list],
                                 [('udp', 'tun'), ('udp', 'relay')])

    def test_control_success_or_partial_dns_confirmation_fails(self):
        for denied in (sample('h3', B), sample('dns-or-fetch-response')):
            with patch.object(q, 'validate', side_effect=[sample('h3', A), denied]):
                with self.assertRaisesRegex(RuntimeError, 'unexpectedly completed'):
                    q.compare(lambda *args: None, 'udp', 'tcp', A)
        with patch.object(q, 'validate', side_effect=[sample('h3', A), sample('tls-error')]):
            self.assertFalse(q.compare(lambda *args: None, 'udp', 'tcp', A))

    def test_exit_mismatch_does_not_pass(self):
        for replies in ([sample('h3', B)],
                        [sample('no-dns-response'), sample('h3', B)],
                        [sample('h3', A), sample('no-dns-response'), sample('h3', B)]):
            with patch.object(q, 'validate', side_effect=replies):
                with self.assertRaisesRegex(RuntimeError, 'exit'):
                    q.compare(lambda *args: None, 'udp', 'tcp', A)

    def test_route_and_minimum_ipv4_quic_mtu(self):
        for route, mtu, valid in (([{'dev': 'tun0'}], 1400, True),
                                  ([{'dev': 'eth0'}], 1400, False),
                                  ([{'dev': 'tun0', 'gateway': '192.0.2.1'}], 1400, False),
                                  ([{'dev': 'tun0'}], 1200, False)):
            with patch.object(q.live, 'read_json', side_effect=[route, [{'mtu': mtu}]]):
                if valid:
                    self.assertEqual(q.route_info(), mtu)
                else:
                    with self.assertRaisesRegex(RuntimeError, 'route|MTU'):
                        q.route_info()

    def test_process_uses_only_authorized_binary_https_and_stdin_config(self):
        proc = SimpleNamespace(returncode=0, stdout=A.encode(), stderr=LOOKUP + SUCCESS)
        with patch.object(q.quic, 'verify_namespace') as ns, patch.object(q.quic, 'verify_binary') as binary, \
                patch.object(q, 'route_info', return_value=1400), \
                patch.object(q.subprocess, 'run', return_value=proc) as run:
            self.assertEqual(q.probe('tun', DIGEST, 'net:[1]'), sample('h3', A))
            ns.assert_called_once_with('net:[1]')
            binary.assert_called_once_with(DIGEST)
            self.assertEqual(run.call_args.args[0], [str(q.quic.SING_BOX), '--disable-color',
                '--config', 'stdin', 'tools', 'fetch', '--outbound', 'probe', 'https://api.ipify.org'])
            self.assertEqual(q.json.loads(run.call_args.kwargs['input']), q.config('tun'))
            self.assertEqual(run.call_args.kwargs['env'], q.quic.ENV)
        with patch.object(q.quic, 'verify_namespace', side_effect=RuntimeError('wrong namespace')), \
                patch.object(q.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'wrong namespace'):
                q.probe('tun', DIGEST, 'net:[1]')
            run.assert_not_called()

    def test_bounded_subprocess_timeout(self):
        with patch.object(q.quic, 'verify_namespace'), patch.object(q.quic, 'verify_binary'), \
                patch.object(q, 'route_info', return_value=1400), patch.object(q.subprocess, 'run',
                    side_effect=subprocess.TimeoutExpired('fetch', 22, output=None, stderr=LOOKUP)):
            self.assertEqual(q.probe('tun', DIGEST, 'net:[1]'), sample('no-dns-response'))

    def test_inconclusive_comparison_still_checks_control_and_session_identity(self):
        sessions = {'udp': ('udp', 'net:[1]', 11, 12), 'tcp': ('tcp', 'net:[2]', 13, 14)}
        with patch.object(q.os, 'getuid', return_value=1000), patch.object(q.os, 'geteuid', return_value=1000), \
                patch.object(q.quic, 'singbox_identity', return_value=(DIGEST, '1.14.9')), \
                patch.object(q.quic, 'authorized_digest', return_value=DIGEST), \
                patch.object(q.quic, 'verify_binary') as verify, \
                patch.object(q.live, 'snapshot', side_effect=lambda cli, name, mode: sessions[name]) as snapshot, \
                patch.object(q.live, 'read_json', return_value={'dns': q.DNS}), \
                patch.object(q.live, 'check_https', side_effect=[A, B, B]) as https, \
                patch.object(q.live, 'probe', return_value={'stun': [A, A]}), \
                patch.object(q, 'compare', return_value=False):
            with self.assertRaises(q.quic.Inconclusive):
                q.check(Path('/project'), 'udp', 'tcp')
            self.assertEqual([x.args[0] for x in https.call_args_list], ['udp', 'tcp', 'tcp'])
            self.assertEqual(snapshot.call_count, 4)
            verify.assert_called_once_with(DIGEST)


if __name__ == '__main__':
    unittest.main(verbosity=2)
