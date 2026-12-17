"""Pure UDP/UoT lab checks; no privileges or real network access required."""
import errno
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent/'experiments/udp'))
import lab_policy as policy
import packet
import live_uot_lab as lab


class UdpLab(unittest.TestCase):
    def test_only_exact_udp_receiver_is_routable(self):
        for role in lab.ROLES:
            c = policy.config(role)
            self.assertEqual(len(c['inbounds']),1)
            self.assertEqual(len(c['outbounds']),1)
            self.assertEqual(c['route']['rules'],[
                {'inbound':'lab-in','network':'udp','ip_cidr':list(policy.TARGET_CIDRS),
                 'port':policy.ECHO_PORT,'action':'route','outbound':'protected'},
                {'action':'reject'},
            ])
            self.assertNotIn('dns',c)
            if role == 'receiver':
                self.assertEqual(c['outbounds'],[{'type':'direct','tag':'protected'}])
            else:
                self.assertEqual(c['outbounds'],[{
                    'type':'socks','tag':'protected','server':'127.0.0.1',
                    'server_port':policy.OUT_PORT,'version':'5','network':'udp',
                    'udp_over_tcp':{'enabled':True,'version':2},
                }])
            if role != 'client':
                self.assertEqual(c['inbounds'][0]['listen'],'127.0.0.1')
            else:
                self.assertEqual(c['inbounds'][0]['address'],policy.TUN_ADDRESSES)
                self.assertFalse(c['inbounds'][0]['auto_route'])
        with self.assertRaises(ValueError):
            policy.config('host')
        self.assertEqual(policy.TARGETS,packet.TARGETS)
        self.assertEqual(policy.ECHO_PORT,packet.PORT)
        self.assertEqual(policy.DENIED_PORT,packet.DENIED_PORT)

    def test_packet_roundtrip_uses_two_distinct_payloads(self):
        mock=MagicMock()
        sock=mock.return_value.__enter__.return_value
        sock.recv.side_effect=lambda n: packet.REPLY + sock.sendall.call_args.args[0]
        with patch.object(packet.socket,'socket',mock):
            self.assertEqual(packet.exchange(policy.TARGETS[0],policy.ECHO_PORT,'reply'),0)
        self.assertEqual(sock.sendall.call_count,2)
        first,second=[x.args[0] for x in sock.sendall.call_args_list]
        self.assertNotEqual(first,second)
        self.assertTrue(first.startswith(packet.PREFIX))

    def test_negative_probe_rejects_actual_delivery_and_unexpected_reply(self):
        mock=MagicMock()
        sock=mock.return_value.__enter__.return_value
        sock.recv.side_effect=lambda n: packet.REPLY + sock.sendall.call_args.args[0]
        with patch.object(packet.socket,'socket',mock):
            with self.assertRaisesRegex(ValueError,'Unexpected UDP delivery'):
                packet.exchange(policy.TARGETS[0],policy.ECHO_PORT,'blocked')
            sock.recv.side_effect=None
            sock.recv.return_value=b'unexpected'
            with self.assertRaisesRegex(ValueError,'Unexpected UDP reply'):
                packet.exchange(policy.TARGETS[0],policy.ECHO_PORT,'blocked')
            sock.recv.side_effect=TimeoutError()
            self.assertEqual(packet.exchange(policy.TARGETS[0],policy.ECHO_PORT,'blocked'),0)
            self.assertEqual(packet.exchange(policy.TARGETS[0],policy.ECHO_PORT,'reply'),2)
            sock.recv.side_effect=OSError(errno.EINVAL,'invalid')
            with self.assertRaises(OSError):
                packet.exchange(policy.TARGETS[0],policy.ECHO_PORT,'blocked')
            with self.assertRaises(ValueError):
                packet.exchange('1.1.1.1',53,'reply')

    def test_retry_only_on_positive_no_reply(self):
        l=lab.Lab()
        with patch.object(l,'packet',side_effect=[
            subprocess.CompletedProcess([],2,'',''),
            subprocess.CompletedProcess([],0,'',''),
        ]) as p, patch.object(lab.time,'sleep'):
            l.expect('client','reply',policy.TARGETS[0],policy.ECHO_PORT,attempts=4)
            self.assertEqual(p.call_count,2)
        with patch.object(l,'packet',return_value=subprocess.CompletedProcess([],1,'','bad reply')) as p:
            with self.assertRaisesRegex(ValueError,'bad reply'):
                l.expect('client','reply',policy.TARGETS[0],policy.ECHO_PORT,attempts=4)
            self.assertEqual(p.call_count,1)
        with patch.object(l,'packet',return_value=subprocess.CompletedProcess([],2,'','')) as p:
            with self.assertRaises(ValueError):
                l.expect('client','blocked',policy.TARGETS[0],policy.ECHO_PORT,attempts=4)
            self.assertEqual(p.call_count,1)

    def test_service_properties_and_namespace_confinement(self):
        l=lab.Lab()
        with patch.object(lab,'unit_state',side_effect=['inactive','active']), \
             patch.object(lab,'run') as r, patch.object(l,'verify_process'):
            l.service('client','worker',['/bin/true'],tun=True)
            args=r.call_args.args
            self.assertIn('--property=NetworkNamespacePath=/run/netns/'+l.names['client'],args)
            self.assertIn('--property=CapabilityBoundingSet=CAP_NET_ADMIN',args)
            self.assertIn('--property=IPAddressDeny=any',args)
            self.assertIn('--property=IPAddressAllow=127.0.0.1/32',args)
            self.assertIn('--property=RestrictNamespaces=yes',args)
            self.assertTrue(r.call_args.kwargs['root'])
        with patch.object(lab,'unit_state',return_value='inactive'):
            with self.assertRaises(ValueError):
                l.service('gateway','bad',['/bin/true'],allow_receiver=True)

    def test_topology_rejects_host_or_extra_link_and_default(self):
        l=lab.Lab()
        l.created['receiver']='net:[123]'
        with patch.object(lab,'output',return_value=l.host_net):
            with self.assertRaises(ValueError): l.topology('receiver')
        with patch.object(lab,'output',side_effect=['net:[123]',json.dumps([{'ifname':'lo'},{'ifname':'eth0'}])]):
            with self.assertRaises(ValueError): l.topology('receiver')
        with patch.object(lab,'output',side_effect=['net:[123]',json.dumps([{'ifname':'lo'}]),'[{"dev":"lo"}]','[]']):
            with self.assertRaises(ValueError): l.topology('receiver')

    def test_cleanup_refuses_unknown_namespace(self):
        l=lab.Lab()
        l.created['receiver']='net:[123]'
        with patch.object(lab,'output',return_value='net:[456]'), patch.object(lab,'run') as r:
            with self.assertRaisesRegex(ValueError,'Cleanup incomplete'):
                l.cleanup()
            r.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
