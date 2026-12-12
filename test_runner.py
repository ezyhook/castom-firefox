"""The suite runner discovers new checks and does not hide later failures."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_tests


class Runner(unittest.TestCase):
    def test_new_suite_runs_after_an_earlier_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'test_first.py').write_text('raise SystemExit(1)\n')
            (root/'test_new_feature.py').write_text("from pathlib import Path\nPath('ran').write_text('yes')\n")
            with patch.object(run_tests, 'LEGACY', frozenset()), contextlib.redirect_stdout(io.StringIO()):
                result = run_tests.run('current', root=root, timeout=10)
            self.assertEqual([x['returncode'] for x in result], [1, 0])
            self.assertEqual((root/'ran').read_text(), 'yes')

    def test_current_and_legacy_groups_partition_all_suites(self):
        all_suites = set(run_tests.suites('all'))
        current = set(run_tests.suites('current'))
        legacy = set(run_tests.suites('legacy'))
        self.assertFalse(current & legacy)
        self.assertEqual(current | legacy, all_suites)
        self.assertIn('test_fresh_profiles.py', current)
        self.assertIn('test_update_baseline.py', current)


if __name__ == '__main__':
    unittest.main(verbosity=2)
