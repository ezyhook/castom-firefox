"""Offline and loopback tests for the disposable destination policy check."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
import errno
import io
import ipaddress
import json
from pathlib import Path
import runpy
import socket
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from experiments.udp import check_policy as policy
from tests.runtime.test_mount_aliases import D
import live_uot_lab as lab

ROOT = Path(__file__).resolve().parents[2]


class DestinationPolicy(unittest.TestCase):
    def test_candidate_rule_is_namespace_only_and_preserves_tcp(self):
        rules = [dict(priority=0, src='all', table='local'),
                 dict(priority=1, src='all', dst='169.254.0.0', dstlen=16,
                      ipproto='udp', action='prohibit'),
                 dict(priority=32766, src='all', table='main')]
        fixture = Mock()
        fixture.IP = '/usr/bin/ip'
        fixture.output.side_effect = [json.dumps(rules), '[{"dev":"tun0"}]']
        with tempfile.TemporaryDirectory() as tmp:
            policy.install_rule(fixture, 'fixture', policy.candidate_rules(tmp))
        fixture.run.assert_called_once_with('/usr/bin/ip', '-4', '-n', 'fixture',
                                            'rule', 'add', *D.LINK_LOCAL_RULE, root=True)
        self.assertEqual(fixture.output.call_args.args[-2:], ('ipproto', 'tcp'))
        for change in (dict(dstlen=32), dict(ipproto='tcp'), dict(action='blackhole'),
                       dict(dport=19042), dict(priority=2), {'not': None}):
            with self.assertRaises(ValueError):
                D.check_link_local_rule([rules[0], dict(rules[1], **change), rules[2]])
        for bad in ([], rules[:1], [rules[0], *rules], rules + rules[1:]):
            with self.assertRaises(ValueError):
                D.check_link_local_rule(bad)

    def test_kernel_guard_requires_both_errors_and_quiet_outbound(self):
        with patch.object(socket, 'socket') as make, patch.object(policy.select, 'select') as ready:
            sock = make.return_value.__enter__.return_value
            ready.return_value = ([], [], [])
            sock.connect_ex.return_value = errno.EACCES
            sock.sendto.side_effect = PermissionError(errno.EACCES, 'fixture')
            policy.kernel_denial(Mock())
            sock.connect_ex.assert_called_once_with(('169.254.1.42', 19042))
            self.assertEqual(sock.sendto.call_args.args[1], ('169.254.1.42', 19042))
            ready.return_value = ([Mock()], [], [])
            with self.assertRaisesRegex(ValueError, 'Outbound'):
                policy.kernel_denial(Mock())
            sock.sendto.side_effect = None
            with self.assertRaisesRegex(ValueError, 'unexpectedly succeeded'):
                policy.kernel_denial(Mock())
            sock.connect_ex.return_value = 0
            with self.assertRaisesRegex(ValueError, 'connect'):
                policy.kernel_denial(Mock())

    def test_only_link_local_client_uses_kernel_guard(self):
        for role in ('client', 'gateway'):
            links = [(1, 'lo')] + ([(2, 'tun0')] if role == 'client' else [])
            with patch.object(policy, 'verify_identity'), patch.object(socket, 'if_nameindex', return_value=links), \
                    patch.object(socket, 'socket'), patch.object(policy, 'kernel_denial') as kernel, \
                    patch.object(policy, 'sample') as sample:
                self.assertEqual(policy.exercise('net:[100]', role, guarded=True), [])
            self.assertEqual(kernel.call_count, int(role == 'client'))
            self.assertEqual(kernel.call_count + sample.call_count, len(policy.cases(role)) + 2)
            self.assertEqual(any(c.args[2] == policy.LINK_LOCAL for c in sample.call_args_list),
                             role == 'gateway')

    def test_controller_configs_and_off_default(self):
        with patch.object(D, 'LIB', ROOT / 'payload/system/controller'):
            configs = dict(policy.configs(vars(D)))
            self.assertEqual(configs['client'], D.tun_config(D._dns.PRESETS['Cloudflare'], 'dual', 'uot-v2'))
            gateway = configs['gateway']
            self.assertEqual(gateway['inbounds'][0]['listen_port'], policy.INBOUND)
            self.assertEqual(gateway['outbounds'][0]['server_port'], policy.PEER)
            self.assertEqual(gateway['route']['rules'][:5], D.udp_rules('firefox-in', 'upstream'))
            with patch.object(D, 'tun_config', return_value=configs['client']):
                with self.assertRaisesRegex(ValueError, 'default UDP policy'):
                    list(policy.configs(vars(D)))

    def test_profile_defaults(self):
        with patch.object(sys, 'path', [str(ROOT / 'payload/app/core'), *sys.path]):
            profile = runpy.run_path(str(ROOT / 'payload/app/core/profile.py'))
        ping = dict(network_contract=1, network_modes=['socks', 'tun'],
                    udp_contract=1, udp_modes=['off', 'uot-v2'])
        policy.check_defaults(profile, ping)
        with patch.dict(profile, mode_args=lambda args: dict(network_mode='tun', udp_mode='uot-v2')):
            with self.assertRaisesRegex(ValueError, 'default profile'):
                policy.check_defaults(profile, ping)

    def test_link_local_rule_cannot_be_missing_or_shadowed(self):
        for shadow in (False, True):
            config = D.tun_config(D._dns.PRESETS['Cloudflare'], 'dual', 'uot-v2')
            rules = config['route']['rules']
            if shadow:
                rules.insert(1, dict(inbound='tun-in', network='udp', action='route'))
            else:
                rules[3]['ip_cidr'].remove('169.254.0.0/16')
            with self.assertRaises(ValueError):
                policy.check_link_local(config, 'tun-in', rules[:1])

    def test_silence_collects_route_and_interface_deltas_without_passing(self):
        def counters(tx, rx):
            return f'tun0: 0 {rx} 0 0 0 0 0 0 0 {tx} 0 0 0 0 0 0'
        with patch.object(Path, 'read_text', side_effect=[counters(13, 9), counters(14, 9)]), \
                patch.object(socket, 'socket'), patch.object(policy.subprocess, 'run') as command, \
                patch.object(policy.select, 'select', return_value=([], [], [])):
            command.return_value.stdout = '[{"dev":"tun0"}]'
            with self.assertRaisesRegex(policy.QuietProbe, 'route=tun0 TX_delta=1 RX_delta=0'):
                policy.sample(Mock(), 'client', '169.254.1.42', 19042, False)
            self.assertEqual(command.call_args.args[0][-3:], ['route', 'get', '169.254.1.42'])

    def test_quiet_sample_does_not_hide_delayed_connection_or_wrong_route(self):
        listener = Mock()
        with patch.object(policy, 'tun_counts', return_value=(1, 0)), patch.object(
                socket, 'socket'), patch.object(policy.subprocess, 'run') as command:
            for dev, message in (('lo', 'Unexpected route'), ('tun0', 'delayed outbound')):
                command.return_value.stdout = json.dumps([dict(dev=dev)])
                with patch.object(policy.select, 'select', side_effect=[([], [], []), ([listener], [], [])]):
                    with self.assertRaisesRegex(ValueError, message) as caught:
                        policy.sample(listener, 'client', '169.254.1.42', 19042, False)
                    self.assertNotIsInstance(caught.exception, policy.QuietProbe)

    def test_quiet_case_preserves_other_denials_and_trailing_control(self):
        events = []
        def send(listener, role, address, port, allowed):
            events.append((address, allowed))
            if address == '169.254.1.42':
                raise policy.QuietProbe('client 169.254.1.42 inconclusive timeout')
        with patch.object(policy, 'verify_identity'), patch.object(
                socket, 'if_nameindex', return_value=[(1, 'lo'), (2, 'tun0')]), patch.object(
                socket, 'socket'), patch.object(policy, 'sample', side_effect=send):
            quiet = policy.exercise('net:[100]', 'client')
        self.assertEqual(len(quiet), 1)
        self.assertEqual(len(events), 14)
        self.assertEqual(events[-1], (policy.PUBLIC, True))

    def test_inconclusive_client_still_checks_gateway_and_cleanup(self):
        instance = Mock(configs={}, names={'client': 'c', 'gateway': 'g'},
                        created={'client': 'net:[101]', 'gateway': 'net:[102]'})
        dispatch = []
        def run(*args, **kwargs):
            if '--child' in args:
                dispatch.append(args[-1])
                quiet = ['client 169.254.1.42 inconclusive timeout'] if args[-1] == 'client' else []
                return Mock(returncode=0, stdout=json.dumps(quiet), stderr='')
            if args[0] == '/usr/bin/journalctl':
                return Mock(stdout='private log entry 169.254.1.42:19042')
        output = io.StringIO()
        with patch.object(lab, 'Lab', return_value=instance), patch.object(lab, 'wait'), \
                patch.object(lab, 'verified_binary', return_value='digest') as binary, \
                patch.object(policy, 'launch_tun'), patch.object(policy.runpy, 'run_path', return_value={k:v for k,v in vars(D).items() if k != 'LINK_LOCAL_RULE'}), \
                patch.object(D, 'LIB', ROOT / 'payload/system/controller'), patch.object(lab, 'run', side_effect=run), \
                redirect_stdout(output), redirect_stderr(output), self.assertRaises(SystemExit) as result:
            instance.proxy.return_value = 'fixture.service'
            policy.run_lab(Path('/fixture'))
        self.assertEqual(result.exception.code, 2)
        self.assertEqual(dispatch, ['client', 'gateway'])
        self.assertIn('PARTIAL: client rejected 11/12', output.getvalue())
        self.assertIn('PASS: gateway rejected 15/15', output.getvalue())
        self.assertIn('journal: yes', output.getvalue())
        self.assertNotIn('private log entry', output.getvalue())
        self.assertNotIn('PASS: isolated destination', output.getvalue())
        self.assertEqual(binary.call_count, 2)
        instance.cleanup.assert_called_once()

    def test_targets_and_positive_controls(self):
        for role, count in (('client', 12), ('gateway', 15)):
            matrix = policy.cases(role)
            self.assertEqual(len(set(matrix)), count)
            self.assertNotIn((policy.PUBLIC, policy.PORT), matrix)
            self.assertEqual((policy.PUBLIC, 53) in matrix, role == 'gateway')
            self.assertTrue(all((policy.PUBLIC, port) in matrix for port in (853, 5353, 5355)))
            self.assertTrue(any(ipaddress.ip_address(ip).version == 6 for ip, _ in matrix))
            links = [(1, 'lo')] + ([(2, 'tun0')] if role == 'client' else [])
            with patch.object(policy, 'verify_identity') as verify, patch.object(
                    socket, 'if_nameindex', return_value=links), patch.object(
                    socket, 'socket'), patch.object(policy, 'sample') as sample:
                policy.exercise('net:[100]', role)
            verify.assert_called_once_with('net:[100]')
            calls = [c.args[2:] for c in sample.call_args_list]
            positive = (policy.PUBLIC, policy.PORT, True)
            self.assertEqual(calls, [positive] + [(ip, port, False) for ip, port in matrix] + [positive])

    def test_no_packets_on_unexpected_interface(self):
        with patch.object(policy, 'verify_identity'), patch.object(
                socket, 'if_nameindex', return_value=[(1, 'lo'), (2, 'eth0')]), patch.object(
                policy, 'sample') as sample:
            with self.assertRaisesRegex(ValueError, 'interfaces'):
                policy.exercise('net:[100]', 'gateway')
            sample.assert_not_called()

    def test_denial_requires_explicit_error_and_quiet_listener(self):
        listener, sock = Mock(), Mock()
        sock.recv.side_effect = ConnectionRefusedError(errno.ECONNREFUSED, 'rejected')
        for first, later, passes in (([sock], [], True), ([], [], False),
                                     ([listener, sock], [], False), ([sock], [listener], False)):
            with patch.object(policy.select, 'select', side_effect=[(first, [], []), (later, [], [])]):
                if passes:
                    policy.expect_denial(listener, sock, 'client', 'fixture')
                else:
                    with self.assertRaises(ValueError):
                        policy.expect_denial(listener, sock, 'client', 'fixture')
        sock.recv.side_effect = None
        sock.recv.return_value = b'x'
        with patch.object(policy.select, 'select', return_value=([sock], [], [])):
            with self.assertRaisesRegex(ValueError, 'unexpected reply'):
                policy.expect_denial(listener, sock, 'gateway', 'fixture')

    def test_gateway_frame_and_loopback_observer(self):
        with socket.socket() as listener, socket.socket() as gateway:
            for server in (listener, gateway):
                server.bind((policy.LOCAL, 0))
                server.listen()
                server.settimeout(3)

            def peer(positive):
                with gateway.accept()[0] as conn:
                    stream = policy.Stream(conn, seconds=3)
                    self.assertEqual(stream.recv(3), b'\x05\x01\x00')
                    stream.send(b'\x05\x00')
                    request = b'\x05\x01\x00' + policy.domain_address(policy.MAGIC, 0)
                    self.assertEqual(stream.recv(len(request)), request)
                    stream.send(b'\x05\x00\x00\x01' + bytes(6))
                    ip = ipaddress.ip_address(policy.PUBLIC if positive else '2001:db8::42')
                    expected = bytes([1, 1 if positive else 4]) + ip.packed + policy.PORT.to_bytes(2, 'big')
                    self.assertEqual(stream.recv(len(expected)), expected)
                    self.assertEqual(stream.recv(2), b'\x00\x20')
                    stream.recv(32)
                    if positive:
                        with socket.create_connection(listener.getsockname(), timeout=3) as out:
                            out.sendall(b'\x05\x01\x00')
                            self.assertEqual(policy.Stream(out).recv(2), b'\x05\x00')
                            out.sendall(request)

            with patch.object(policy, 'INBOUND', gateway.getsockname()[1]), ThreadPoolExecutor(1) as pool:
                for allowed in (True, False, True):
                    future = pool.submit(peer, allowed)
                    policy.sample(listener, 'gateway', policy.PUBLIC if allowed else '2001:db8::42',
                                  policy.PORT, allowed)
                    future.result(timeout=4)

    def test_lab_cleanup_even_on_probe_error(self):
        instance = Mock(configs={}, names={"client": "cf-fixture-client"})
        instance.created = {'client': 'net:[101]'}
        with patch.object(lab, 'Lab', return_value=instance), patch.object(
                lab, 'verified_binary'), patch.object(policy, 'launch_tun'), patch.object(
                policy.runpy, 'run_path', return_value={k:v for k,v in vars(D).items() if k != 'LINK_LOCAL_RULE'}), patch.object(
                D, 'LIB', ROOT / 'payload/system/controller'), patch.object(lab, 'run') as command:
            command.return_value.returncode = 1
            command.return_value.stderr = 'probe failed'
            with self.assertRaisesRegex(ValueError, 'probe failed'):
                policy.run_lab(Path('/fixture'))
            instance.cleanup.assert_called_once()
            args = command.call_args.args
            self.assertIn('--bounding-set=-all', args)
            self.assertLess(args.index('--no-new-privs'), args.index('/usr/bin/python3'))

    def test_namespace_removal_verified_with_privileged_test(self):
        instance = lab.Lab()
        instance.created['client'] = 'net:[101]'
        with patch.object(lab, 'output', side_effect=['net:[101]', '']), patch.object(lab, 'run') as run:
            instance.cleanup()
        run.assert_called_with('/usr/bin/test', '!', '-e', '/run/netns/' + instance.names['client'], root=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
