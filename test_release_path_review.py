"""The review is intentionally red until the full data layout is implemented."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from project_paths import ProjectPaths
import release_path_review as audit
import trusted_runtime as runtime


class Review(unittest.TestCase):
    def test_project_path_contract(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            project = parent/'chosen'
            project.mkdir()
            alias = parent/'alias'
            alias.symlink_to(project, target_is_directory=True)
            p = ProjectPaths(alias)
            self.assertEqual(p.data, project/'data')
            self.assertEqual(p.directory('profiles'), project/'data/profiles')
            self.assertEqual(p.wire_root('profiles-v4'), project/'data/profiles')
            self.assertEqual(p.directory('flatpak'), project/'data/flatpak')
            self.assertEqual(p.fresh_marker, project/'data/state/install/fresh-install.json')
            self.assertEqual(p.controller_config, project/'data/config/controller.json')
            self.assertEqual(p.directory('system'), project/'data/system/controller')
            self.assertEqual(p.directory('bin'), project/'data/bin')
            for key, relative in __import__('project_paths').DIRECTORIES.items():
                self.assertEqual(p.directory(key), p.data/relative)
            with self.assertRaises(ValueError):
                p.setting('../escape')

    def test_root_mapping_agrees_without_importing_user_module(self):
        p = ProjectPaths('/home/demo/chosen')
        trust = runtime.build_record(p.project, 1000, {name: 'a'*64 for name in runtime.SOURCE_FILES}, 'b'*64)
        relative = {name for name, *_ in runtime.persistent_files(trust)}
        self.assertIn(str(p.controller_config.relative_to(p.data)), relative)
        self.assertIn(str((p.directory('system')/'daemon.py').relative_to(p.data)), relative)
        self.assertIn(str((p.directory('bin')/('b'*64)).relative_to(p.data)), relative)

    def test_known_blocking_consumers_found(self):
        results = list(audit.findings())
        self.assertTrue(any(kind == 'privileged-legacy' and path == 'system-setup.py' for kind, path, *_ in results))
        self.assertTrue(any(kind == 'legacy-user-data' and path.endswith('/project_paths.py') for kind, path, *_ in results))
        self.assertTrue(any(kind == 'legacy-flatpak' and path.endswith('/project_paths.py') for kind, path, *_ in results))
        self.assertFalse(any(kind == 'fixed-home' and path.endswith('/check-platform.sh') for kind, path, *_ in results))
        self.assertFalse(any(path.startswith(('fixtures/', 'tests/')) for _, path, *_ in results))
        self.assertFalse(any(kind == 'fixed-home' and path.startswith('runtime-controller/') for kind, path, *_ in results))
        self.assertTrue(any(kind=='versioned-path-review' and path.endswith('/daemon.py') for kind,path,*_ in results))

    def test_no_requested_version_names_in_canonical_modules(self):
        self.assertEqual(list(audit.canonical_version_findings()), [])
        for text in ('v55','v52','v56','v57','castom_firefoxd_v55','V55_DIR','cf_v57_config','v5.7/stage','deleted-v4','archives-v4','profiles-v4','V4_DIR'):
            self.assertTrue(audit.OLD_VERSION_IDENTIFIERS.search(text), text)

    def test_release_stays_blocked(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(audit.report())
        self.assertIn('RESULT: RELEASE BLOCKED', out.getvalue())


if __name__ == '__main__':
    unittest.main(verbosity=2)
