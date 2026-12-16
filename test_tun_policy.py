"""Pure policy and disposable route checks. No systemd, sockets or root."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent/'experiments/tun'))
import policy
import live_probe
from dns_settings import PRESETS


class TunPolicy(unittest.TestCase):
    def test_preset_matrix_and_only_protected_egress(self):
        for dns in PRESETS.values():
            for mode in ('dual','ipv4'):
                with self.subTest(dns=dns['host'], mode=mode):
                    c = policy.config(dns, mode)
                    self.assertEqual(len(c['inbounds']),1)
                    self.assertEqual(c['inbounds'][0]['interface_name'],'tun0')
                    self.assertEqual(c['inbounds'][0]['stack'],'gvisor')
                    self.assertFalse(c['inbounds'][0]['auto_route'])
                    self.assertEqual(c['inbounds'][0]['dns_mode'],'disabled')
                    self.assertEqual(len(c['inbounds'][0]['address']),2 if mode=='dual' else 1)
                    self.assertEqual(c['outbounds'],[dict(type='socks',tag='protected',
                                        server='127.0.0.1',server_port=1080,version='5',network='tcp')])
                    self.assertEqual(c['route']['final'],'protected')
                    rules=c['route']['rules']
                    self.assertLess(next(i for i,r in enumerate(rules) if r.get('port')==53),
                                    next(i for i,r in enumerate(rules) if r.get('network')=='udp'))
                    self.assertIn(dict(inbound='tun-in',network='udp',action='reject'),rules)
                    self.assertIn(dict(inbound='tun-in',port=853,action='reject'),rules)
                    if mode=='ipv4':
                        self.assertEqual(rules[0],dict(inbound='tun-in',ip_version=6,action='reject'))
                    server,=c['dns']['servers']
                    self.assertEqual(server['server'],dns['ip'])
                    self.assertEqual(server['server_port'],dns['port'])
                    self.assertEqual(server['path'],dns['path'])
                    self.assertEqual(server['tls'],dict(enabled=True,server_name=dns['host'],insecure=False))
                    self.assertEqual(server['detour'],'protected')
                    self.assertEqual(c['dns']['final'],'remote-dns')

    def test_invalid_mode_and_resolver_rejected(self):
        with self.assertRaises(ValueError):
            policy.config(PRESETS['Cloudflare'],'auto')
        for bad in [dict(PRESETS['Cloudflare'],ip='127.0.0.1'),
                    dict(PRESETS['Cloudflare'],host='bad host'),
                    dict(PRESETS['Cloudflare'],path='//other')]:
            with self.assertRaises(ValueError):
                policy.config(bad,'dual')

    def test_interface_validation(self):
        lo = dict(ifname='lo',flags=['UP'])
        tun = dict(ifname='tun0',flags=['UP'],addr_info=[
            dict(local='172.29.150.1',prefixlen=30,family='inet'),
            dict(local='fd45:fe8a:6270::1',prefixlen=126,family='inet6'),
        ])
        policy.check_links([lo])
        policy.check_links([lo,tun],ready=True)
        for links in ([lo,tun,dict(ifname='eth0')],[lo],[lo,dict(tun,flags=[])],
                      [lo,dict(tun,addr_info=[])], [lo,dict(tun,addr_info=tun['addr_info']+
                                                       [dict(local='10.1.1.1',prefixlen=24,family='inet')])]):
            with self.assertRaises(ValueError):
                policy.check_links(links,ready=True)
        with self.assertRaises(ValueError):
            policy.check_links([lo,tun],ready=True,mode='ipv4')

    def test_exact_default_routes(self):
        route = [dict(dst='default',dev='tun0')]
        policy.check_routes(route,route,'dual')
        policy.check_routes(route,[],'ipv4')
        for r4,r6,mode in [([],route,'dual'),(route,[],'dual'),
                           (route,route,'ipv4'),([dict(dst='default',dev='eth0')],route,'dual'),
                           ([dict(dst='default',dev='tun0',gateway='192.0.2.1')],route,'dual'),
                           (route+route,route,'dual')]:
            with self.assertRaises(ValueError):
                policy.check_routes(r4,r6,mode)

    def test_transient_unit_has_namespace_and_loopback_egress(self):
        with patch.object(live_probe,'cmd') as command:
            live_probe.run_unit('fixture.service','cf-tun-probe-fixture',['/trusted/bin'],
                                ['CapabilityBoundingSet=CAP_NET_ADMIN'])
        argv=command.call_args.args
        self.assertIn('--property=NetworkNamespacePath=/run/netns/cf-tun-probe-fixture',argv)
        self.assertIn('--property=NoNewPrivileges=yes',argv)
        self.assertIn('--property=IPAddressDeny=any',argv)
        self.assertIn('--property=IPAddressAllow=127.0.0.1/32',argv)
        self.assertIn('--property=RestrictNamespaces=yes',argv)
        self.assertIn(f'--property=User={live_probe.os.getuid()}',argv)
        self.assertIn('--property=RuntimeMaxSec=180s',argv)
        self.assertTrue(command.call_args.kwargs['root'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
