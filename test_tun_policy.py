"""Pure policy and disposable route checks. No systemd, sockets or root."""
import sys
import subprocess
from contextlib import redirect_stdout
from io import StringIO
import unittest
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent/'experiments/tun'))
import policy
import live_probe
import probe_network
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


    def test_numeric_controls_use_identical_destination(self):
        domain = probe_network.curl_args('socks')
        socks = probe_network.curl_args('socks-ip','104.26.12.205')
        tun = probe_network.curl_args('tun','104.26.12.205')
        self.assertIn('--socks5-hostname', domain)
        self.assertIn('--socks5', socks)
        self.assertNotIn('--socks5-hostname', socks)
        self.assertNotIn('--socks5', tun)
        self.assertEqual(tun[tun.index('--proxy')+1], '')
        for args in (socks,tun):
            self.assertEqual(args[args.index('--resolve')+1],
                             'api.ipify.org:443:104.26.12.205')
            self.assertEqual(args[-1], 'https://api.ipify.org')
            self.assertNotIn('--insecure', args)
        for mode, addr in [('tun',None),('socks-ip','127.0.0.1'),
                           ('tun','224.0.0.1'),('socks','8.8.8.8')]:
            with self.assertRaises(ValueError):
                probe_network.curl_args(mode,addr)

    def test_comparison_probes_both_paths_and_propagates_failures(self):
        address, exit_ip = '104.26.12.205', '8.8.8.8'
        fail = subprocess.CalledProcessError(56,['curl'],stderr='TLS EOF')
        for responses, expected in [
            ([exit_ip,exit_ip], None),
            ([exit_ip,fail], 'Numeric SOCKS control passed'),
            ([fail,exit_ip], 'SOCKS numeric control failed'),
            ([fail,fail], 'Both numeric HTTPS paths failed'),
            ([exit_ip,'9.9.9.9'], 'Exit IP changed'),
        ]:
            with self.subTest(expected=expected), redirect_stdout(StringIO()):
                with patch.object(live_probe,'probe',side_effect=[address]+responses) as probe:
                    if expected:
                        with self.assertRaisesRegex(ValueError,expected):
                            live_probe.compare_paths('fixture',exit_ip)
                    else:
                        live_probe.compare_paths('fixture',exit_ip)
                    self.assertEqual(probe.call_args_list, [
                        call('fixture','dns'),
                        call('fixture','socks-ip',address),
                        call('fixture','tun',address),
                    ])


    def test_monitor_requires_latest_event_for_exact_interface_and_index(self):
        missing = 'ERROR[0000] network: missing default interface'
        valid = 'INFO[0001] network: updated default interface tun0, index 2'
        mismatch = 'INFO[0001] network: updated default interface tun0, index 23'
        other = 'INFO[0002] network: updated default interface eth0, index 2'
        self.assertIsNone(live_probe.default_interface_event(missing,2))
        self.assertIsNone(live_probe.default_interface_event(mismatch,2))
        self.assertIsNone(live_probe.default_interface_event(valid+'\n'+missing,2))
        self.assertIsNone(live_probe.default_interface_event(valid+'\n'+other,2))
        self.assertIsNotNone(live_probe.default_interface_event(missing+'\n'+valid,2))
        self.assertIsNotNone(live_probe.default_interface_event(valid+', type other',2))

    def test_monitor_waits_through_missing_and_later_route_changes(self):
        missing = 'ERROR network: missing default interface'
        valid = 'INFO network: updated default interface tun0, index 2'
        logs = [missing, missing+'\n'+valid, missing+'\n'+valid,
                missing+'\n'+valid+'\n'+missing,
                missing+'\n'+valid+'\n'+missing+'\n'+valid]
        logs += [logs[-1]]*2
        # Simulated monotonic clock advances by 0.1s each call. 0.35s quiet
        # requires observing more than one poll after the final update.
        clock = iter(i/10 for i in range(100))
        with patch.object(live_probe.time,'monotonic',side_effect=lambda: next(clock)), \
                patch.object(live_probe.time,'sleep'), \
                patch.object(live_probe,'unit_state',return_value='active'), \
                patch.object(live_probe,'result',side_effect=logs) as journal:
            live_probe.wait_default_interface('fixture.service',2,seconds=5,quiet=.35)
        self.assertEqual(journal.call_count,7)

    def test_monitor_timeout_is_failure_not_fallback(self):
        clock = iter(i/10 for i in range(100))
        with patch.object(live_probe.time,'monotonic',side_effect=lambda: next(clock)), \
                patch.object(live_probe.time,'sleep'), \
                patch.object(live_probe,'unit_state',return_value='active'), \
                patch.object(live_probe,'result',return_value='network: missing default interface'):
            with self.assertRaisesRegex(ValueError,'did not stabilize'):
                live_probe.wait_default_interface('fixture.service',2,seconds=.6)


if __name__ == '__main__':
    unittest.main(verbosity=2)
