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


if __name__ == '__main__':
    unittest.main(verbosity=2)
