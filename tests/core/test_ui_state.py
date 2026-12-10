import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ui_state
from ip_mode_status import settings


class PreferencesTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'config'/'state.json'
            self.assertIsNone(ui_state.load(path))
            ui_state.save('us', path)
            self.assertEqual(ui_state.load(path), 'us')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            ui_state.save('demo', path)
            self.assertEqual(ui_state.load(path), 'demo')
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_invalid_or_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'state.json'
            for content in ('{', 'null', '[]', '{"last_profile":"../us"}'):
                path.write_text(content)
                self.assertIsNone(ui_state.load(path))
            with self.assertRaises(ValueError):
                ui_state.save('../us', path)

    def test_restore_and_fallback(self):
        self.assertEqual(ui_state.choose(['demo','us'], None, 'us'), 'us')
        self.assertEqual(ui_state.choose(['us','demo'], 'demo', 'us'), 'demo')
        self.assertEqual(ui_state.choose(['demo'], None, 'us'), 'demo')
        self.assertIsNone(ui_state.choose([], None, 'us'))

    def test_atomic_failure_keeps_previous(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'state.json'
            ui_state.save('us', path)
            with patch('ui_state.os.replace', side_effect=OSError('failure')):
                with self.assertRaises(OSError):
                    ui_state.save('demo', path)
            self.assertEqual(ui_state.load(path), 'us')
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_gateway_valid(self):
        data = dict(managed=True, services={'dns':'active'}, bpf='attached', gateway=1102, ip_mode='dual')
        self.assertEqual(settings(data), (1102,'dual'))
        self.assertEqual(settings(dict(data,ip_mode='ipv4')), (1102,'ipv4'))
        for change in ({'managed':False},{'gateway':True},{'gateway':1099},{'bpf':''},{'ip_mode':'invalid'}):
            with self.assertRaises(ValueError):
                settings(dict(data,**change))

    def test_inactive_gateway_no_traceback(self):
        p = subprocess.run([sys.executable,str(Path(__file__).with_name('ip_mode_status.py'))],input=json.dumps({'managed':False,'services':{'dns':'inactive'}}),text=True,capture_output=True)
        self.assertEqual(p.returncode,1)
        self.assertEqual(p.stdout,'')
        self.assertIn('Start the selected Firefox profile first',p.stderr)
        self.assertNotIn('Traceback',p.stderr)
