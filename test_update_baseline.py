"""Offline compatibility matrix tests; no downloads or live network access."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import fresh_layout


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class UpdateBaseline(unittest.TestCase):
    def run_case(self, script):
        with tempfile.TemporaryDirectory(prefix='cf-update-baseline-') as td:
            project = Path(td).resolve()/'candidate'
            fresh_layout.stage_project(project)
            prefix = """
import json, sys
from pathlib import Path
from unittest.mock import patch
project = Path(sys.argv[1])
sys.path.insert(0,str(project/'app/updates'))
import updates as u
binary = project/'data/bin/fixture'
"""
            result = subprocess.run([sys.executable,'-B','-c',prefix+script,str(project)],
                                    text=True,capture_output=True,timeout=60)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_matrix_with_no_profiles(self):
        self.run_case(r'''
seen = []
def inspect(path, operation, config, timeout):
    assert path == binary and operation == 'check'
    assert config.is_relative_to(project/'data/state/updates')
    cfg = json.loads(config.read_text())
    out = cfg['outbounds'][0]
    kind = 'HTTPS' if out.get('tls') else 'SOCKS5' if out['type']=='socks' else 'HTTP'
    mode = cfg['dns']['strategy']
    auth = 'username' in out
    assert out['server']=='192.0.2.1'
    seen.append((kind,mode,auth))
with patch.object(u.offline_sandbox,'run',side_effect=inspect):
    assert u.validate_baseline(binary)==12
assert set(seen)=={(k,m,a) for k in ('SOCKS5','HTTP','HTTPS')
                  for m in ('prefer_ipv4','ipv4_only') for a in (False,True)}
assert not any((project/'data/profiles').iterdir())
assert not list((project/'data/state/updates').glob('baseline-*'))
''')

    def test_baseline_failure_stops_and_cleans(self):
        self.run_case(r'''
with patch.object(u.offline_sandbox,'run',side_effect=ValueError('fixture')) as run:
    try:u.validate_baseline(binary)
    except ValueError as exc:assert 'Candidate rejected baseline' in str(exc)
    else:raise AssertionError('Failure ignored')
    run.assert_called_once()
assert not list((project/'data/state/updates').glob('baseline-*'))
assert not any((project/'data/bin').iterdir())
''')


    def test_profile_inventory_and_private_stage(self):
        self.run_case(r'''
from proxies import Catalogue
import hashlib
ident='a'*32
Catalogue().write({ident:dict(name='Demo',kind='SOCKS5',host='127.0.0.1',
                             port=1096,auth=True,secret_id='b'*32)})
def make(folder, directory, name):
    p=project/'data'/folder/directory
    p.mkdir(mode=0o700)
    c=dict(name=name,timezone='UTC',locale='en_US.UTF-8',
           browser_language='en-US',gateway_port=1105,proxy_id=ident)
    file=p/'config.json'
    file.write_text(json.dumps(c));file.chmod(0o600)
    return file
active=make('profiles','demo','demo')
archived=make('archives','demo--20261211T120000--abcdef123456','demo')
seen=[]
def check(path,operation,config,timeout):
    assert config.is_relative_to(project/'data/state/updates')
    out=json.loads(config.read_text())['outbounds'][0]
    assert out['username']==out['password']=='probe'
    seen.append(config)
with patch.object(u.offline_sandbox,'run',side_effect=check):
    assert u.validate_configs(binary)==(2,[])
assert len(seen)==2 and not any(p.exists() for p in seen)
''')

    def test_missing_configuration_refused(self):
        self.run_case(r'''
(project/'data/profiles/demo').mkdir(mode=0o700)
with patch.object(u.offline_sandbox,'run') as run:
    try:u.validate_configs(binary)
    except ValueError as exc:assert 'Unsafe profile config' in str(exc)
    else:raise AssertionError('Missing config silently ignored')
    run.assert_not_called()
''')

    def test_unsafe_configuration_refused(self):
        self.run_case(r'''
p=project/'data/profiles/demo';p.mkdir(mode=0o700)
file=p/'config.json';file.write_text('{}');file.chmod(0o644)
with patch.object(u.offline_sandbox,'run') as run:
    try:u.validate_configs(binary)
    except ValueError as exc:assert 'Unsafe profile config' in str(exc)
    else:raise AssertionError('Public configuration accepted')
    run.assert_not_called()
''')

    def test_empty_inventory(self):
        self.run_case(r'''
with patch.object(u.offline_sandbox,'run') as run:
    assert u.validate_configs(binary)==(0,[])
    run.assert_not_called()
''')


    def test_release_archive_reused(self):
        self.run_case(r'''
import hashlib
data=b'official archive fixture'
asset=dict(sha256=hashlib.sha256(data).hexdigest(),size=len(data),url='https://example.invalid/release')
with patch.object(u,'fetch',return_value=data) as fetch:
    assert u.release_archive(asset)==data
    assert u.release_archive(asset)==data
    fetch.assert_called_once_with(asset['url'],asset['size'])
file=project/'data/downloads/sing-box'/(asset['sha256']+'.tar.gz')
assert file.read_bytes()==data
assert file.stat().st_mode & 0o777 == 0o600
''')

    def test_corrupt_cached_archive_refused(self):
        self.run_case(r'''
import hashlib
data=b'official archive fixture'
asset=dict(sha256=hashlib.sha256(data).hexdigest(),size=len(data),url='https://example.invalid/release')
with patch.object(u,'fetch',return_value=data):
    u.release_archive(asset)
file=project/'data/downloads/sing-box'/(asset['sha256']+'.tar.gz')
file.write_bytes(b'x'*len(data))
with patch.object(u,'fetch') as fetch:
    try:u.release_archive(asset)
    except ValueError as exc:assert 'SHA256 mismatch' in str(exc)
    else:raise AssertionError('Corrupt cache accepted')
    fetch.assert_not_called()
assert file.read_bytes()==b'x'*len(data)
''')

    def test_bad_download_not_published(self):
        self.run_case(r'''
import hashlib
data=b'official archive fixture'
asset=dict(sha256=hashlib.sha256(data).hexdigest(),size=len(data),url='https://example.invalid/release')
with patch.object(u,'fetch',return_value=b'x'*len(data)):
    try:u.release_archive(asset)
    except ValueError as exc:assert 'SHA256 or length mismatch' in str(exc)
    else:raise AssertionError('Bad download accepted')
assert not list((project/'data/downloads/sing-box').iterdir())
''')

    def test_cached_symlink_refused(self):
        self.run_case(r'''
import hashlib
data=b'official archive fixture'
asset=dict(sha256=hashlib.sha256(data).hexdigest(),size=len(data),url='https://example.invalid/release')
with patch.object(u,'fetch',return_value=data):
    u.release_archive(asset)
file=project/'data/downloads/sing-box'/(asset['sha256']+'.tar.gz')
other=project/'data/downloads/fixture'
other.write_bytes(data);other.chmod(0o600)
file.unlink();file.symlink_to(other)
with patch.object(u,'fetch') as fetch:
    try:u.release_archive(asset)
    except (OSError,ValueError):pass
    else:raise AssertionError('Cache symlink accepted')
    fetch.assert_not_called()
assert other.read_bytes()==data
''')


    def test_udp_trial_uses_only_assigned_proxy_and_never_retries_tcp(self):
        self.run_case(r'''
from proxies import Catalogue
import rpc
tcp, udp = 'a'*32, 'b'*32
entries={key:dict(name=key,kind='SOCKS5',host='127.0.0.1',port=port,
                  auth=False,secret_id=None) for key,port in [(tcp,1096),(udp,1099)]}
Catalogue().write(entries)
for name,key,mode in [('control',tcp,'off'),('enabled',udp,'uot-v2')]:
    path=project/'data/profiles'/name
    path.mkdir(mode=0o700)
    config=dict(name=name,timezone='UTC',locale='en_US.UTF-8',browser_language='en-US',
                gateway_port=1104 if key==tcp else 1105,proxy_id=key,network_mode='tun',udp_mode=mode)
    file=path/'config.json'
    file.write_text(json.dumps(config))
    file.chmod(0o600)
assert u.udp_trial_proxies()=={udp}
success=u.UOT_TRIAL_PREFIX+'192.0.2.42'
with patch.object(u,'proxy_available',return_value=True) as preflight, \
     patch.object(rpc,'call',return_value=success) as call:
    assert u.automatic_trial()==success
    ep=preflight.call_args.args[0]
    assert ep['port']==1099
    call.assert_called_once_with('probe-auto',endpoint=ep,udp_mode='uot-v2')
    for reply in (success.replace(' with UoT v2',''),u.UOT_TRIAL_PREFIX+'unavailable',
                  ValueError('STUN mismatch')):
        call.reset_mock()
        call.side_effect=[reply]
        try:u.automatic_trial()
        except ValueError:pass
        else:raise AssertionError('Missing UDP proof accepted')
        call.assert_called_once_with('probe-auto',endpoint=ep,udp_mode='uot-v2')
    call.reset_mock()
    preflight.reset_mock()
    preflight.return_value=False
    try:u.automatic_trial()
    except ValueError as exc:assert 'UoT' in str(exc)
    else:raise AssertionError('Unrelated TCP proxy accepted')
    preflight.assert_called_once_with(ep,timeout=5)
    call.assert_not_called()
    entries[udp]['kind']='HTTP'
    Catalogue().write(entries)
    try:u.automatic_trial()
    except ValueError as exc:assert 'SOCKS5' in str(exc)
    else:raise AssertionError('HTTP proxy accepted')
    call.assert_not_called()
''')

    def test_automatic_trial_without_profiles(self):
        self.run_case(r'''
from proxies import Catalogue
import rpc
import endpoint
ident='a'*32
item=dict(name='Local',kind='SOCKS5',host='127.0.0.1',
          port=1096,auth=False,secret_id=None)
Catalogue().write({ident:item})
ep=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',
        port=1096,credentials=None)
with patch.object(endpoint,'prepare',return_value=ep) as prepare, \
     patch.object(u,'proxy_available',return_value=True) as available, \
     patch.object(rpc,'call',return_value='PASS') as call:
    assert u.automatic_trial()=='PASS'
    assert prepare.call_args.args==(item,None)
    assert 0<prepare.call_args.kwargs['timeout']<=15
    available.assert_called_once_with(ep,timeout=5)
    call.assert_called_once_with('probe-auto',endpoint=ep)
assert not any((project/'data/profiles').iterdir())
''')

    def test_automatic_trial_without_proxy_refused(self):
        self.run_case(r'''
import rpc
with patch.object(rpc,'call') as call:
    try:u.automatic_trial()
    except ValueError as exc:assert 'Configure a proxy' in str(exc)
    else:raise AssertionError('Missing proxy accepted')
    call.assert_not_called()
''')

    def test_automatic_trial_unavailable_proxy_refused(self):
        self.run_case(r'''
from proxies import Catalogue
import rpc
Catalogue().write({'a'*32:dict(name='Local',kind='SOCKS5',
    host='127.0.0.1',port=1096,auth=False,secret_id=None)})
with patch.object(u,'proxy_available',return_value=False),patch.object(rpc,'call') as call:
    try:u.automatic_trial()
    except ValueError as exc:assert 'No usable configured proxy' in str(exc)
    else:raise AssertionError('Closed port accepted')
    call.assert_not_called()
''')

    def test_automatic_trial_rpc_failure_not_retried(self):
        self.run_case(r'''
from proxies import Catalogue
import rpc
Catalogue().write({ident:dict(name=ident,kind='SOCKS5',
    host='127.0.0.1',port=port,auth=False,secret_id=None)
    for ident,port in [('a'*32,1096),('b'*32,1099)]})
with patch.object(u,'proxy_available',return_value=True), \
     patch.object(rpc,'call',side_effect=ValueError('fixture RPC failure')) as call:
    try:u.automatic_trial()
    except ValueError as exc:assert 'fixture RPC failure' in str(exc)
    else:raise AssertionError('Failed RPC accepted')
    call.assert_called_once()
''')


if __name__ == '__main__':
    unittest.main(verbosity=2)
