"""Pure policy and disposable route checks. No systemd, sockets or root."""
import sys
import subprocess
import tempfile
import os
from contextlib import redirect_stdout
from io import StringIO
import unittest
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'experiments/tun'))
import policy
import browser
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


    def test_active_readiness_retries_only_until_real_success(self):
        fail = subprocess.CalledProcessError(1,['probe'],stderr='startup reset')
        with redirect_stdout(StringIO()), \
                patch.object(live_probe.time,'sleep') as sleep, \
                patch.object(live_probe,'unit_state',return_value='active'), \
                patch.object(live_probe,'probe',side_effect=[fail,'8.8.8.8']) as probe:
            live_probe.wait_data_plane('ns','fixture','8.8.8.8')
        self.assertEqual(probe.call_args_list,[call('ns','ready')]*2)
        sleep.assert_called_once_with(1)

    def test_active_readiness_failure_is_bounded_and_exit_mismatch_is_fatal(self):
        with redirect_stdout(StringIO()), \
                patch.object(live_probe.time,'sleep'), \
                patch.object(live_probe,'unit_state',return_value='active'), \
                patch.object(live_probe,'probe',side_effect=TimeoutError()) as probe:
            with self.assertRaisesRegex(ValueError,'did not become ready'):
                live_probe.wait_data_plane('ns','fixture','8.8.8.8')
            self.assertEqual(probe.call_count,4)
        with patch.object(live_probe,'unit_state',return_value='active'), \
                patch.object(live_probe,'probe',return_value='9.9.9.9') as probe:
            with self.assertRaisesRegex(ValueError,'exit IP differs'):
                live_probe.wait_data_plane('ns','fixture','8.8.8.8')
            probe.assert_called_once()
        with patch.object(live_probe,'unit_state',return_value='failed'), \
                patch.object(live_probe,'probe') as probe:
            with self.assertRaisesRegex(ValueError,'worker exited'):
                live_probe.wait_data_plane('ns','fixture','8.8.8.8')
            probe.assert_not_called()

    def test_readiness_uses_real_protected_dns_and_numeric_tls(self):
        with patch.object(probe_network,'dns_address',return_value='104.26.12.205') as dns, \
                patch.object(probe_network,'exit_ip',return_value='8.8.8.8') as https:
            self.assertEqual(probe_network.readiness(),'8.8.8.8')
        dns.assert_called_once_with(timeout=4)
        https.assert_called_once_with('tun','104.26.12.205',max_time=8)

    def test_offline_probe_rejects_success_http_or_completed_tls(self):
        for rc, stdout, accepted in [(7,'000 0.000000',True),(28,'000 0.000000',True),
                                      (56,'000 0.000000',True),(0,'200 0.1',False),
                                      (56,'000 0.1',False),(22,'403 0.1',False),
                                      (60,'000 0.000000',False),(56,'',False)]:
            with self.subTest(rc=rc,stdout=stdout), patch.object(
                    probe_network.subprocess,'run',
                    return_value=subprocess.CompletedProcess([],rc,stdout,'')) as run:
                if accepted:
                    self.assertIn('PASS:',probe_network.offline('104.26.12.205'))
                else:
                    with self.assertRaises(ValueError):
                        probe_network.offline('104.26.12.205')
                argv=run.call_args.args[0]
                self.assertEqual(argv[argv.index('--resolve')+1],
                                 'api.ipify.org:443:104.26.12.205')
                self.assertEqual(argv[argv.index('--proxy')+1],'')
                self.assertNotIn('--insecure',argv)

    def test_relay_fault_stops_only_disposable_relay_and_recovers(self):
        with redirect_stdout(StringIO()), \
                patch.object(live_probe,'cmd') as command, \
                patch.object(live_probe,'unit_state',return_value='inactive'), \
                patch.object(live_probe,'relay_listener',return_value=''), \
                patch.object(live_probe,'verify_topology') as topology, \
                patch.object(live_probe,'probe',side_effect=['PASS','8.8.8.8']) as probe, \
                patch.object(live_probe,'start_relay') as start, \
                patch.object(live_probe,'wait_data_plane') as ready:
            live_probe.exercise_relay_fault('ns','tun','relay','restored','sock','net:[1]',
                                            'dual','8.8.8.8','104.26.12.205')
        command.assert_called_once_with(live_probe.SYSTEMCTL,'stop','relay',root=True)
        self.assertEqual(topology.call_count,3)
        self.assertEqual(probe.call_args_list,[call('ns','offline','104.26.12.205'),
                                              call('ns','tun','104.26.12.205')])
        start.assert_called_once_with('restored','ns','sock','net:[1]')
        ready.assert_called_once_with('ns','tun','8.8.8.8')


    def test_cleanup_can_confirm_missing_recovery_unit_but_not_unknown_state(self):
        for rc, stdout, expected in [
            (1,'LoadState=not-found\nActiveState=inactive\nMainPID=0\n','inactive'),
            (1,'LoadState=not-found\nActiveState=active\nMainPID=4\n',None),
            (0,'LoadState=loaded\nActiveState=failed\nMainPID=4\n',None),
            (1,'',None),
        ]:
            with self.subTest(rc=rc,stdout=stdout), patch.object(live_probe,'cmd',
                    return_value=subprocess.CompletedProcess([],rc,stdout,'')):
                if expected:
                    self.assertEqual(live_probe.unit_state('missing.service'),expected)
                else:
                    with self.assertRaises(ValueError):
                        live_probe.unit_state('missing.service')


    def test_browser_uses_transparent_mode_and_selected_doh(self):
        for dns in PRESETS.values():
            for mode in ('dual','ipv4'):
                prefs=browser.preferences(dns,mode,'en-US',Path('/tmp/test-browser'))
                self.assertEqual(prefs['network.proxy.type'],0)
                self.assertEqual(prefs['network.proxy.socks'],'')
                self.assertEqual(prefs['network.trr.mode'],3)
                self.assertEqual(prefs['network.trr.bootstrapAddr'],dns['ip'])
                self.assertEqual(prefs['network.trr.uri'],
                                 'https://'+dns['host']+dns['path'])
                self.assertEqual(prefs['network.dns.disableIPv6'],mode=='ipv4')
                self.assertFalse(prefs['network.http.http3.enable'])
                self.assertFalse(prefs['media.peerconnection.enabled'])

    def test_browser_launch_flags_match_isolation_and_audio_is_explicit(self):
        project=Path('/fixture/project')
        home=project/'data/cache/cf-tun-browser-fixture'
        store=project/'data/flatpak'
        for audio in (False,True):
            args=browser.flatpak_args(project,home,store,'net:[2]','net:[1]',
                                      ('Europe/Warsaw','en_US.UTF-8','en-US'),audio)
            self.assertEqual(args[:4],['/usr/bin/python3','-I','-B',
                                       str(project/'app/core/private-flatpak.py')])
            for flag in ('--sandbox','--share=network','--unshare=ipc',
                         '--no-session-bus','--no-a11y-bus','--nosocket=system-bus',
                         '--nosocket=session-bus','--nosocket=x11','--socket=wayland',
                         '--nofilesystem=host:reset','--die-with-parent',
                         '--filesystem='+str(home)+':rw',
                         '--env=PROBE_EXPECTED_NETNS=net:[2]',
                         '--env=PROBE_HOST_NETNS=net:[1]'):
                self.assertIn(flag,args)
            self.assertIn('--socket=pulseaudio' if audio else '--nosocket=pulseaudio',args)
            self.assertNotIn('--nosocket=pulseaudio' if audio else '--socket=pulseaudio',args)
            self.assertNotIn('--device=all',args)
            self.assertEqual(args[-3:-1],[browser.REF,'-c'])
            self.assertIn('exec firefox --no-remote --new-instance --profile',args[-1])
        subprocess.run(['/bin/sh','-n'],input=browser.PREFLIGHT,text=True,check=True)

    def test_temporary_browser_home_created_without_existing_profile_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp)
            browser.private_directory(home,os.getuid())
            browser.prepare_home(home,PRESETS['Cloudflare'],'ipv4','en-US')
            user_js=home/'firefox/user.js'
            self.assertEqual(user_js.stat().st_mode & 0o777,0o600)
            self.assertIn('user_pref("network.proxy.type", 0);',user_js.read_text())
            self.assertIn('user_pref("network.trr.mode", 3);',user_js.read_text())
            self.assertTrue((home/'Downloads').is_dir())
            with self.assertRaises(FileExistsError):
                browser.prepare_home(home,PRESETS['Cloudflare'],'ipv4','en-US')

    def test_browser_settings_copy_only_desktop_fields(self):
        raw='/private/old/home\n1103\nEurope/Warsaw\nen_US.UTF-8\nen-US\nproxy-id\nyes'
        self.assertEqual(browser.profile_settings(raw),('Europe/Warsaw','en_US.UTF-8','en-US'))
        with self.assertRaises(ValueError):
            browser.profile_settings(raw.replace('en_US.UTF-8','invalid'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
