"""Exercise two fresh profiles in the actual staged payload without live services."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import fresh_layout


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class FreshProfiles(unittest.TestCase):
    def test_two_profiles_and_shared_store(self):
        with tempfile.TemporaryDirectory(prefix='cf-fresh-profiles-') as tmp:
            root = Path(tmp).resolve()
            project = root/'candidate'
            fresh_layout.stage_project(project)
            script = r'''
import argparse
import importlib.util
import os
from pathlib import Path
import sys
from unittest.mock import patch

project = Path(sys.argv[1])
data = project/'data'
sys.path[:0] = [str(project/'app'/group) for group in ('core','ui','updates')]
import profile, backend, manage, proxies, desktop_entries, rpc
assert profile.ROOT == backend.ROOT == manage.ROOT == data/'profiles'
proxy = 'a'*32
catalogue = proxies.Catalogue()
catalogue.write({proxy: dict(name='Fixture',kind='SOCKS5',host='127.0.0.1',
                             port=1096,auth=False,secret_id=None)})
with patch.object(profile.subprocess,'check_output',return_value='en_US.utf8\n'):
    for name, port in [('alpha',1105),('beta',1106)]:
        profile.create(argparse.Namespace(name=name,timezone='UTC',
                       locale='en_US.UTF-8',language='en-US',port=port,proxy=proxy))
    try:
        profile.create(argparse.Namespace(name='gamma',timezone='UTC',
                       locale='en_US.UTF-8',language='en-US',port=1105,proxy=proxy))
    except ValueError as exc:
        assert 'already assigned' in str(exc)
    else:
        raise AssertionError('Duplicate gateway port accepted')
homes = []
for name in ('alpha','beta'):
    config, home = profile.load(name)
    assert home == data/'profiles'/name/'home'
    assert (home/'firefox/user.js').read_text() == profile.preferences(config,home)
    assert not list(home.rglob('sing-box'))
    homes.append(home)
(homes[0]/'firefox/fixture').write_bytes(b'alpha')
assert not (homes[1]/'firefox/fixture').exists()
spec = importlib.util.spec_from_file_location('cf_private',project/'app/core/private-flatpak.py')
fp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fp)
store, env = fp.store_env()
assert store == data/'flatpak' and env['FLATPAK_USER_DIR'] == str(store)
assert desktop_entries.sync(project,project.parent/'xdg') == 2
assert desktop_entries.profile_names(project) == ['alpha','beta']
status = dict(version='5.5',uid=os.getuid(),storage_layout=2,
              project=str(project),updates='runtime')
with patch.object(rpc,'exchange',side_effect=[status,'ok']) as exchange:
    assert rpc.call('idle',name='alpha') == 'ok'
    exchange.assert_called_with('idle',name='alpha',project=str(project),storage_layout=2)
with patch.object(rpc,'exchange',return_value=dict(status,project='/foreign')) as exchange:
    try:
        rpc.call('start',name='alpha')
    except ValueError:
        pass
    else:
        raise AssertionError('Foreign controller accepted')
    exchange.assert_called_once_with('ping')
for old in ('profiles-v4','archives-v4','proxy-catalog','dns-catalog','backups','deleted-v4','v5.7/stage'):
    assert not (project/old).exists(),old
print('PASS: independent profiles, shared Flatpak, bound RPC and desktop entries')
'''
            result = subprocess.run([sys.executable,'-B','-c',script,str(project)],
                                    text=True,capture_output=True,timeout=60)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
