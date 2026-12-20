"""Staged profile, launch gate, and encrypted snapshot tests; no root."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import fresh_layout


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class ProfileNetworkMode(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='cf-network-mode-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.project = self.root / 'candidate'
        fresh_layout.stage_project(self.project)
        self.core = self.project / 'app/core'
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o700)
        # Reuse the audio test's isolated guard fixture.
        with (self.core / 'update_guard.py').open('a') as stream:
            stream.write('\ndef runtime_directory(): return Path(os.environ["XDG_RUNTIME_DIR"])\n')
        self.env = dict(os.environ, XDG_RUNTIME_DIR=str(self.runtime),
                        PYTHONDONTWRITEBYTECODE='1')
        self.python(r'''
from argparse import Namespace
from unittest.mock import patch
import profile
from dns_settings import PRESETS
with patch.object(profile.subprocess, 'check_output', return_value='en_US.utf8\n'):
    for name, port, mode in [('legacy', 1105, None), ('tunnel', 1106, 'tun')]:
        profile.create(Namespace(name=name, timezone='UTC', locale='en_US.UTF-8',
                       language='en-US', port=port, proxy='a'*32, audio=True,
                       dns=PRESETS['Quad9'], ip_mode='ipv4', network_mode=mode))
''')

    def python(self, script):
        preamble = '''
from pathlib import Path
import sys
project = Path.cwd().parents[1]
sys.path[:0] = [str(project/'app'/g) for g in ('core','ui','updates','storage','transfer')]
'''
        result = subprocess.run([sys.executable, '-B', '-c', preamble + script],
                                cwd=self.core, env=self.env, text=True,
                                capture_output=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_udp_opt_in_is_persisted_and_launcher_is_fail_closed(self):
        self.python(r''' 
from argparse import Namespace
import os
from unittest.mock import patch
import backend, manage, profile
from network_mode import udp_mode
old,home=profile.load('tunnel')
assert udp_mode(old)=='off'
args=Namespace(name='tunnel',timezone='UTC',locale='en_US.UTF-8',
               language='en-US',port=1106,proxy='a'*32,udp_mode='uot-v2')
with patch.object(manage,'validate_target'),patch.object(manage,'idle') as idle:
    manage.edit(profile,args)
    idle.assert_called_once_with('tunnel')
    updated,_=profile.load('tunnel')
    assert udp_mode(updated)=='uot-v2' and updated['audio'] is True
    assert backend.read_profile('tunnel')['udp_mode']=='uot-v2'
    assert backend.create_args('tunnel','UTC','en_US.UTF-8','en-US',
        1106,'a'*32,udp_mode='uot-v2')[-2:]==['--udp-mode','uot-v2']
    read=['/usr/bin/python3',profile.HERE/'profile.py','read','tunnel']
    with patch.dict(os.environ,{'CASTOM_NETWORK_MODE':'tun','CASTOM_UDP_MODE':'off'}):
        assert backend.run(read).returncode!=0
    with patch.dict(os.environ,{'CASTOM_NETWORK_MODE':'tun','CASTOM_UDP_MODE':'uot-v2'}):
        assert backend.run(read).returncode==0
    prefs=(home/'firefox/user.js').read_text()
    assert 'user_pref("network.proxy.type", 0);' in prefs
    assert 'user_pref("network.trr.mode", 3);' in prefs
    assert 'user_pref("network.trr.uri", "https://dns.quad9.net/dns-query");' in prefs
    assert 'user_pref("network.trr.bootstrapAddr", "9.9.9.9");' in prefs
    assert 'user_pref("media.peerconnection.enabled", false);' in prefs
    assert 'user_pref("network.http.http3.enable", false);' in prefs
    args.network_mode='socks'; args.udp_mode=None
    try: manage.edit(profile,args)
    except ValueError: pass
    else: raise AssertionError('Implicit UDP downgrade')
    assert profile.load('tunnel')[0]==updated
    args.network_mode='tun'; args.proxy='b'*32
    try: manage.edit(profile,args)
    except ValueError: pass
    else: raise AssertionError('Proxy changed without explicit UDP choice')
    assert profile.load('tunnel')[0]==updated
    args.proxy='a'*32; args.network_mode='socks'; args.udp_mode='off'
    manage.edit(profile,args)
    disabled,_=profile.load('tunnel')
    assert 'udp_mode' not in disabled and disabled['network_mode']=='socks'
''')

    def test_tun_dashboard_reports_fresh_gateway_ipv4_and_active_dns(self):
        self.python(r'''
from types import SimpleNamespace
from unittest.mock import patch
import backend, dns_probe, manager_shell as shell, profile_dashboard as dashboard
from dns_settings import PRESETS
from network_mode import start_order

status=dict(managed=True, browser_present=True, network_mode='tun', gateway=1106,
            gateway_uid=62001, tun_uid=62002, ip_mode='dual', dns=PRESETS['Quad9'],
            external_ip_at_start='192.0.2.1', namespace='castom-firefox4-tunnel',
            services={part:'active' for part in start_order('tun')},
            bpf='\n'.join(f'{i} {hook} {name}' for i,(hook,name) in enumerate(shell.HOOKS.items(),1)))
for live in (status, dict(status, udp_mode='uot-v2', udp_verified_at_start=True)):
    result=SimpleNamespace(stdout='GATEWAY=127.0.0.1:1106 MODE=dual\n192.0.2.2\n',stderr='',returncode=0)
    with patch.object(shell,'read_json',return_value=live), \
            patch.object(backend,'run',return_value=result) as run, \
            patch.object(dns_probe,'probe',return_value='OK') as probe:
        rows,_=dashboard.network_check(backend,'tunnel')
        run.assert_called_once_with(['/usr/bin/bash',backend.HERE/'check-ip-mode.sh','tunnel'],timeout=85)
        probe.assert_called_once_with('tunnel',live['dns'])
        values=dict(rows)
        assert values[dashboard.tr('Внешний IPv4 (тест)')]=='192.0.2.2'
        assert values[dashboard.tr('DNS активного шлюза')]=='dns.quad9.net (9.9.9.9)'
        assert values[dashboard.tr('Проверяемый транспорт')].startswith('SOCKS gateway')
        # A failed request must never substitute the startup address.
        result.returncode=1
        result.stdout='GATEWAY=127.0.0.1:1106 MODE=dual\n'
        rows,_=dashboard.network_check(backend,'tunnel')
        assert dict(rows)[dashboard.tr('Внешний IPv4 (тест)')]=='—'
''')

    def test_profile_edits_and_legacy_launcher_gate(self):
        self.python(r'''
from argparse import Namespace
import contextlib, json
from unittest.mock import patch
import backend, client, manage, profile
from network_mode import network_mode
old, oldhome = profile.load('legacy')
tun, home = profile.load('tunnel')
assert 'network_mode' not in old and network_mode(old) == 'socks'
assert network_mode(tun) == 'tun'
assert 'network.trr.uri' not in (oldhome/'firefox/user.js').read_text()
assert 'user_pref("network.proxy.type", 0);' in (home/'firefox/user.js').read_text()
assert 'user_pref("network.trr.mode", 3);' in (home/'firefox/user.js').read_text()
assert 'user_pref("network.trr.bootstrapAddr", "9.9.9.9");' in (home/'firefox/user.js').read_text()
assert backend.read_profile('legacy')['network_mode'] == 'socks'
info = backend.read_profile('tunnel')
assert info['network_mode'] == 'tun' and info['ip_mode'] == 'ipv4' and info['audio']
for invalid in (None, '', False, 1, [], {}, 'auto'):
    try: profile.validate(dict(tun, network_mode=invalid), 'tunnel')
    except ValueError: pass
    else: raise AssertionError('Invalid network mode accepted')
bad = dict(tun)
bad.pop('proxy_id'); bad.pop('dns'); bad.pop('ip_mode')
bad['upstream_port'] = 1099
try: profile.validate(bad, 'tunnel')
except ValueError: pass
else: raise AssertionError('Legacy upstream accepted explicit TUN')
assert backend.create_args('tunnel','UTC','en_US.UTF-8','en-US',
                           1106,'a'*32,network_mode='tun')[-2:] == ['--network-mode','tun']
# The shell launcher consumes read; this must reject a TUN profile even if
# a direct legacy controller launch bypasses the updated client.
read = ['/usr/bin/python3', profile.HERE/'profile.py', 'read']
legacy = backend.run(read + ['legacy'])
assert legacy.returncode == 0 and len(legacy.stdout.splitlines()) == 7, legacy.stderr
denied = backend.run(read + ['tunnel'])
assert denied.returncode != 0 and 'network mode mismatch' in denied.stderr
# A controller-selected TUN mode is accepted only for a matching profile.
import os
with patch.dict(os.environ, {'CASTOM_NETWORK_MODE':'tun'}):
    assert backend.run(read + ['tunnel']).returncode == 0
    assert backend.run(read + ['legacy']).returncode != 0
# Old controllers are rejected before profile preferences or credentials.
with patch.object(client,'call',return_value={'version':'5.5'}) as rpc, \
     patch.object(client,'runtime',return_value=home), \
     patch.object(manage,'patched'), patch.object(manage,'idle'), \
     patch.object(manage,'lock',side_effect=lambda *a:contextlib.nullcontext()), \
     patch.object(backend,'read_profile',return_value=info), \
     patch.object(backend,'run') as command, patch.object(client,'Catalogue') as cat:
    try: client.start('tunnel')
    except ValueError as exc: assert 'does not support TUN' in str(exc), exc
    else: raise AssertionError('Legacy controller accepted TUN')
    rpc.assert_called_once_with('ping')
    command.assert_not_called(); cat.assert_not_called()
# The new controller receives the exact extension, not a generic command.
from types import SimpleNamespace
ping={'version':'5.5','network_contract':1,'network_modes':['socks','tun']}
cat=SimpleNamespace(locked=lambda:contextlib.nullcontext(),read=lambda:{info['upstream']:{'auth':False}})
with patch.dict(os.environ,{'XDG_SESSION_TYPE':'wayland','WAYLAND_DISPLAY':'wayland-0'}), \
     patch.object(client,'call',side_effect=[ping,'started',{'browser_present':False,'managed':False}]) as rpc, \
     patch.object(client,'runtime',return_value=home), \
     patch.object(manage,'patched'), patch.object(manage,'idle'), \
     patch.object(manage,'lock',side_effect=lambda *a:contextlib.nullcontext()), \
     patch.object(backend,'read_profile',return_value=info), \
     patch.object(backend,'run',return_value=SimpleNamespace(returncode=0)), \
     patch.object(client,'Catalogue',return_value=cat),patch.object(client,'prepare',return_value={'fixture':True}):
    client.start('tunnel')
    assert rpc.call_args_list[1].args==('start',)
    assert rpc.call_args_list[1].kwargs['network_mode']=='tun'
args = Namespace(name='tunnel',timezone='Europe/Warsaw',locale='en_US.UTF-8',
                 language='en-US',port=1106,proxy='a'*32)
with patch.object(manage,'validate_target'), patch.object(manage,'idle') as idle:
    manage.edit(profile,args)
    idle.assert_not_called()
    edited,_ = profile.load('tunnel')
    assert edited['network_mode'] == 'tun' and edited['audio'] is True
    assert edited['dns'] == tun['dns'] and edited['ip_mode'] == tun['ip_mode']
    args.network_mode = 'socks'
    idle.side_effect = ValueError('active namespace')
    try: manage.edit(profile,args)
    except ValueError as exc: assert 'active namespace' in str(exc)
    else: raise AssertionError('Mode change while active was accepted')
    assert profile.load('tunnel')[0] == edited
    idle.side_effect = None; idle.reset_mock()
    manage.edit(profile,args)
    idle.assert_called_once_with('tunnel')
    switched,_ = profile.load('tunnel')
    assert switched['network_mode'] == 'socks' and switched['audio'] is True
    assert switched['dns'] == edited['dns'] and switched['ip_mode'] == edited['ip_mode']
    prefs = (home/'firefox/user.js').read_text()
    assert 'user_pref("network.proxy.type", 1);' in prefs
    assert 'user_pref("network.trr.mode", 5);' in prefs
    assert 'user_pref("network.trr.bootstrapAddr", "");' in prefs
    assert 'user_pref("network.trr.custom_uri", "");' in prefs
    assert backend.run(read + ['tunnel']).returncode == 0
    args.network_mode = None
    manage.edit(profile,args)
    assert profile.load('tunnel')[0]['network_mode'] == 'socks'
assert profile.load('legacy')[0] == old
''')

    def test_encrypted_restore_and_rollback_preserve_network_mode(self):
        self.python(r'''
from argparse import Namespace
import contextlib
from unittest.mock import patch
import backup as b, manage, profile, transfer as t
from proxies import Catalogue
ident = 'a'*32
Catalogue().write({ident:dict(name='Demo',kind='SOCKS5',host='127.0.0.1',
                             port=1096,auth=False,secret_id=None)})
original, home = profile.load('tunnel')
(home/'firefox/cookies.sqlite').write_bytes(b'tun browser data')
archive = b.backup_root()/'network.cfbackup'
password = 'synthetic-network-mode-test-123'
with patch.object(b,'offline',side_effect=lambda **kw:contextlib.nullcontext(b.names(project))):
    result = b.create(archive,password,components=None,code=False)
extracted = project.parent/'extracted'
b.extract(archive,password,extracted)
assert t.source_config(profile,extracted/'profiles-v4/tunnel','tunnel',result) == original
args = Namespace(name='tunnel',timezone='UTC',locale='en_US.UTF-8',
                 language='en-US',port=1106,proxy=ident,network_mode='socks')
with patch.object(manage,'validate_target'), patch.object(manage,'idle'):
    manage.edit(profile,args)
switched, _ = profile.load('tunnel')
assert switched['network_mode'] == 'socks'
(home/'firefox/cookies.sqlite').write_bytes(b'socks browser data')
with patch.object(b,'offline',side_effect=lambda **kw:contextlib.nullcontext(b.names(project))), \
     patch.object(manage,'validate_target'):
    restored = b.restore_profile(archive,password,'tunnel','tunnel')
    previous = Path(restored.split('PREVIOUS PROFILE: ')[1])
    assert profile.load('tunnel')[0] == original
    assert (home/'firefox/cookies.sqlite').read_bytes() == b'tun browser data'
    b.rollback_profile(previous.parent.parent.name,'tunnel','tunnel')
assert profile.load('tunnel')[0] == switched
assert (home/'firefox/cookies.sqlite').read_bytes() == b'socks browser data'
''')


if __name__ == '__main__':
    unittest.main(verbosity=2)
