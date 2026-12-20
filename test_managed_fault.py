"""Model a managed network failure without contacting systemd or the network."""
import errno
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from experiments.udp import check_fault as fault


class ManagedFault(unittest.TestCase):
    def setUp(self):
        self.stops = []
        self.after = set()
        self.token = 'a' * 24
        self.events = []

    def run_command(self, command, **options):
        def reply(output, code=0):
            return SimpleNamespace(stdout=output, returncode=code)
        if command[0] == 'fixture':
            name = command[-1]
            self.events.append(('status', name))
            offline = name == 'udp-test' and self.stops
            if self.stops:
                self.assertEqual(self.after, set(fault.NETWORK))
            status = dict(managed=True, browser_present=True, network_mode='tun',
                          namespace='castom-firefox4-' + name, bpf=' '.join(fault.live.HOOKS),
                          gateway_uid=62001, tun_uid=62002,
                          services=dict.fromkeys(fault.NETWORK, 'inactive' if offline else 'active')
                                   | {'browser': 'active'})
            if name == 'udp-test':
                status.update(udp_mode='uot-v2', udp_verified_at_start=True)
            return reply(json.dumps(status))
        if command[0] == fault.SYSTEMCTL:
            key = next(k for k in fault.NETWORK if command[-1] ==
                       f'castom-firefox4-{k}-udp-test-{self.token}.service')
            if self.stops:
                self.after.add(key)
                return reply('LoadState=not-found\nActiveState=inactive\nMainPID=0\n', 4)
            return reply('LoadState=loaded\nActiveState=active\nMainPID=111\n')
        self.assertEqual(tuple(command[:2]), fault.SUDO)
        if command[2] == '/usr/bin/stat':
            return reply(b'101' if command[-1].endswith('udp-test') else b'102')
        if command[2] == '/usr/bin/cat':
            token = self.token if '/udp-test/' in command[-1] else 'b' * 24
            return reply((token + '\n').encode())
        if command[2] == fault.SYSTEMCTL:
            self.stops.append(command[3:])
            return reply('')
        self.assertEqual(command[2:5], ('/usr/bin/ip', 'netns', 'exec'))
        self.assertIn('--bounding-set=-all', command)
        self.assertIn('--no-new-privs', command)
        self.events.append((command[-2], command[-1]))
        if command[-2] == '--verify-offline':
            self.assertTrue(self.stops)
            return reply(b'{"offline":true}')
        if command[-2] == '--tun-udp-readiness':
            return reply(b'{"stun":["192.0.2.1","192.0.2.1"]}')
        self.assertEqual(command[-2], '--tun-readiness')
        return reply(b'{"socks":"192.0.2.1","tun":"192.0.2.1"}')

    def test_exact_unit_then_observe_shutdown_before_status_and_recheck_control(self):
        with patch.object(fault.live.os, 'getuid', return_value=1000), \
             patch.object(fault.live.os, 'geteuid', return_value=1000), \
             patch.object(fault.subprocess, 'run', side_effect=self.run_command), patch('builtins.print'):
            fault.check_fault('fixture', 'udp-test', 'release-test', 'tun')
        self.assertEqual(self.stops, [['stop', f'castom-firefox4-tun-udp-test-{self.token}.service']])
        self.assertEqual(self.events[-4:], [('--verify-offline', 'net:[101]'),
                         ('status', 'release-test'), ('--tun-readiness', 'net:[102]'),
                         ('status', 'release-test')])

    def test_invalid_component_or_changed_generation_cannot_stop_a_service(self):
        with patch.object(fault, 'state', return_value='active'), \
             patch.object(fault, 'generation', return_value='b'*24), \
             patch.object(fault.subprocess, 'run') as command:
            for part in ('browser', '*', 'tun'):
                with self.assertRaises(RuntimeError):
                    fault.stop_and_observe('udp-test', part, self.token)
            command.assert_not_called()

    def test_incomplete_shutdown_cannot_trigger_status_rpc(self):
        with patch.object(fault.live, 'check', return_value=['target','control']), \
             patch.object(fault.live, 'snapshot', return_value='target'), \
             patch.object(fault, 'generation', return_value=self.token), \
             patch.object(fault, 'state', return_value='active'), \
             patch.object(fault.subprocess, 'run'), patch.object(fault.time, 'monotonic', side_effect=[0,31]), \
             patch.object(fault.live, 'read_json') as status, patch('builtins.print'):
            with self.assertRaisesRegex(RuntimeError,'Incomplete network shutdown'):
                fault.check_fault('fixture', 'udp-test', 'release-test', 'tun')
            status.assert_not_called()

    def test_offline_probe_rejects_an_accepted_datagram_or_timeout(self):
        import socket
        with patch('experiments.udp.packet.verify_identity'), \
             patch.object(socket,'if_nameindex',return_value=[(1,'lo')]), \
             patch.object(socket,'socket') as factory:
            sock = factory.return_value.__enter__.return_value
            sock.connect.side_effect = OSError(errno.ENETUNREACH, 'no route')
            self.assertIn('unexpectedly accepted', fault.verify_offline('net:[101]')['error'])
            sock.sendto.side_effect = TimeoutError()
            self.assertIn('Inconclusive', fault.verify_offline('net:[101]')['error'])
            sock.sendto.side_effect = OSError(errno.ENETUNREACH, 'no route')
            self.assertEqual(fault.verify_offline('net:[101]'), {'offline': True})


if __name__ == '__main__':
    unittest.main(verbosity=2)
