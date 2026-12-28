"""Unprivileged tests of the Stage 2D candidate data contract."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HERE / 'payload/app/core'))
sys.path.insert(0, str(HERE / 'experiments/tun'))

import browser
import contract
from dns_settings import PRESETS


class TunContract(unittest.TestCase):
    def profile(self, **fields):
        return dict(name='demo', timezone='Europe/Warsaw', locale='en_US.UTF-8',
                    browser_language='en-US', audio=True, ip_mode='dual',
                    dns=dict(PRESETS['Cloudflare']), **fields)

    def ping(self):
        return dict(network_contract=1, network_modes=['socks', 'tun'])

    def status(self, mode):
        return dict(managed=True, browser_present=True, network_mode=mode,
                    services=dict.fromkeys(contract.start_order(mode), 'active'))

    def test_legacy_and_explicit_modes(self):
        self.assertEqual(contract.network_mode({}), 'socks')
        for mode in ('socks', 'tun'):
            self.assertEqual(contract.network_mode({'network_mode': mode}), mode)
        for bad in (None, '', 'TUN', 'auto', 1, True, [], {}, ' tun'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                contract.network_mode({'network_mode': bad})
        for bad in (None, [], 'tun'):
            with self.assertRaises(ValueError):
                contract.network_mode(bad)

    def test_mode_edits_preserve_profile_and_require_idle(self):
        original = self.profile()
        idle = Mock()
        unchanged = contract.edit_mode(original, None, verify_idle=idle)
        self.assertEqual(unchanged, original)
        self.assertIsNot(unchanged, original)
        idle.assert_not_called()
        tun = contract.edit_mode(original, 'tun', verify_idle=idle)
        idle.assert_called_once_with()
        self.assertEqual(tun, dict(original, network_mode='tun'))
        self.assertNotIn('network_mode', original)
        idle.reset_mock()
        self.assertEqual(contract.edit_mode(tun, None, verify_idle=idle), tun)
        self.assertEqual(contract.edit_mode(tun, 'tun', verify_idle=idle), tun)
        idle.assert_not_called()
        self.assertEqual(contract.edit_mode(tun, 'socks', verify_idle=idle),
                         dict(original, network_mode='socks'))
        idle.assert_called_once_with()

    def test_idle_failure_and_invalid_mode_never_modify_original(self):
        original = self.profile(network_mode='tun')
        before = json.dumps(original, sort_keys=True)
        idle = Mock(side_effect=ValueError('Namespace still has processes'))
        with self.assertRaisesRegex(ValueError, 'Namespace still has processes'):
            contract.edit_mode(original, 'socks', verify_idle=idle)
        idle.reset_mock()
        with self.assertRaisesRegex(ValueError, 'Invalid network mode'):
            contract.edit_mode(original, 'auto', verify_idle=idle)
        idle.assert_not_called()
        self.assertEqual(json.dumps(original, sort_keys=True), before)

    def test_json_round_trip_preserves_independent_fields(self):
        for mode in ('socks', 'tun'):
            for ip_mode in ('ipv4', 'dual'):
                original = self.profile(network_mode=mode)
                original['ip_mode'] = ip_mode
                original['dns'] = dict(PRESETS['Quad9'])
                original['audio'] = False
                restored = json.loads(json.dumps(original))
                self.assertEqual(contract.network_mode(restored), mode)
                self.assertEqual(restored, original)
                edit = contract.edit_mode(restored, None, verify_idle=Mock())
                edit['timezone'] = 'America/New_York'
                self.assertEqual(contract.network_mode(edit), mode)
                self.assertEqual(edit['dns'], original['dns'])
                self.assertEqual(edit['ip_mode'], ip_mode)
                self.assertIs(edit['audio'], False)

    def test_legacy_rpc_unchanged_tun_requires_exact_contract(self):
        old = {'version': '5.5', 'storage_layout': 2}
        self.assertEqual(contract.start_fields({}, old), {})
        self.assertEqual(contract.start_fields({'network_mode': 'socks'}, old), {})
        with self.assertRaisesRegex(ValueError, 'does not support TUN'):
            contract.start_fields({'network_mode': 'tun'}, old)
        self.assertEqual(contract.start_fields({'network_mode': 'tun'}, self.ping()),
                         {'network_mode': 'tun'})
        self.assertEqual(contract.start_fields({}, self.ping()), {})
        for bad in (None, {}, dict(self.ping(), network_contract=True),
                    dict(self.ping(), network_contract='1'),
                    dict(self.ping(), network_contract=2),
                    dict(self.ping(), network_modes='tun'),
                    dict(self.ping(), network_modes=['tun', 'tun']),
                    dict(self.ping(), network_modes=['socks', {}]),
                    dict(self.ping(), network_modes=['socks', 'tun', 'auto'])):
            with self.subTest(bad=bad):
                self.assertFalse(contract.supports_tun(bad))
                with self.assertRaises(ValueError):
                    contract.start_fields({'network_mode': 'tun'}, bad)
        self.assertTrue(contract.supports_tun(dict(network_contract=1,
                                                  network_modes=['tun', 'socks'])))

    def test_start_and_stop_order(self):
        self.assertEqual(contract.start_order('socks'),
                         ('dns', 'relay-host', 'relay-netns', 'browser'))
        self.assertEqual(contract.start_order('tun'),
                         ('dns', 'relay-host', 'relay-netns', 'tun', 'browser'))
        self.assertEqual(contract.stop_order('tun'),
                         ('browser', 'tun', 'relay-netns', 'relay-host', 'dns'))
        self.assertEqual(contract.stop_order('socks'),
                         ('browser', 'relay-netns', 'relay-host', 'dns'))
        with self.assertRaises(ValueError):
            contract.stop_order('unknown')

    def test_status_legacy_and_explicit_modes(self):
        legacy = self.status('socks')
        del legacy['network_mode']
        contract.check_active_status({}, legacy)
        contract.check_active_status({'network_mode': 'socks'}, self.status('socks'))
        contract.check_active_status({'network_mode': 'tun'}, self.status('tun'))
        legacy['services']['tun'] = 'inactive'
        contract.check_active_status({}, legacy)

    def test_status_requires_exact_mode_and_active_parts(self):
        tun = self.status('tun')
        invalid = [None, {}, dict(tun, managed=False), dict(tun, browser_present=1),
                   dict(tun, network_mode='socks'), dict(tun, services=None),
                   dict(tun, services={'tun': 'active'})]
        missing = dict(tun)
        del missing['network_mode']
        invalid.append(missing)
        for part in contract.start_order('tun'):
            for value in ('inactive', 'activating', 'failed', 'unknown'):
                invalid.append(dict(tun, services=dict(tun['services'], **{part: value})))
        invalid.append(dict(tun, services=dict(tun['services'], alien='active')))
        for status in invalid:
            with self.subTest(status=status), self.assertRaises(ValueError):
                contract.check_active_status({'network_mode': 'tun'}, status)
        socks = self.status('socks')
        for value in ('active', 'failed', 'unknown', 'activating'):
            with self.assertRaises(ValueError):
                contract.check_active_status({}, dict(socks, services=dict(socks['services'], tun=value)))

    def test_tun_preferences_match_disposable_browser(self):
        for dns in PRESETS.values():
            for ip_mode in ('ipv4', 'dual'):
                profile = self.profile(network_mode='tun')
                profile['dns'], profile['ip_mode'] = dns, ip_mode
                actual = contract.network_preferences(profile)
                baseline = browser.preferences(dns, ip_mode, 'en-US', Path('/tmp/home'))
                for key in actual.keys() & baseline.keys():
                    self.assertEqual(actual[key], baseline[key], key)
                self.assertEqual(actual['network.proxy.type'], 0)
                self.assertEqual(actual['network.trr.mode'], 3)
                self.assertEqual(actual['network.trr.bootstrapAddr'], dns['ip'])

    def test_custom_resolver_and_mode_switch_reset_stale_preferences(self):
        profile = self.profile(network_mode='tun')
        profile['dns'] = dict(PRESETS['Cloudflare'], port=8443, path='/custom')
        profile['ip_mode'] = 'ipv4'
        tun = contract.network_preferences(profile)
        self.assertEqual(tun['network.trr.uri'], 'https://cloudflare-dns.com:8443/custom')
        self.assertIs(tun['network.dns.disableIPv6'], True)
        self.assertEqual(tun['network.proxy.socks_port'], 0)
        profile = contract.edit_mode(profile, 'socks', verify_idle=Mock())
        socks = contract.network_preferences(profile)
        self.assertEqual(socks['network.proxy.type'], 1)
        self.assertEqual(socks['network.proxy.socks'], '127.0.0.1')
        self.assertEqual(socks['network.proxy.socks_port'], 1080)
        self.assertIs(socks['network.proxy.socks_remote_dns'], True)
        self.assertIs(socks['network.proxy.socks5_remote_dns'], True)
        self.assertEqual(socks['network.trr.mode'], 5)
        for key in ('network.trr.uri', 'network.trr.custom_uri', 'network.trr.bootstrapAddr'):
            self.assertEqual(socks[key], '')
        self.assertIs(socks['network.dns.disableIPv6'], False)
        for prefs in (socks, tun):
            self.assertIs(prefs['network.http.http3.enable'], False)
            self.assertIs(prefs['media.peerconnection.enabled'], False)
        self.assertEqual(set(socks), set(tun))

    def test_invalid_dns_and_ip_mode_rejected_before_preferences(self):
        for mode in ('socks', 'tun'):
            profile = self.profile(network_mode=mode)
            for bad in (dict(profile, ip_mode='auto'),
                        dict(profile, dns=dict(PRESETS['Cloudflare'], ip='127.0.0.1'))):
                with self.assertRaises(ValueError):
                    contract.network_preferences(bad)


if __name__ == '__main__':
    unittest.main(verbosity=2)
