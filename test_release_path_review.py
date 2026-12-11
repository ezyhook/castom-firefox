"""Source readiness is independent of externally recorded desktop acceptance."""
import contextlib
import io
import shutil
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

    def test_known_compatibility_and_os_paths_remain_informational(self):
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

    def test_source_ready_does_not_claim_desktop_acceptance(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(audit.report())
        self.assertIn('RESULT: SOURCE READY', out.getvalue())
        self.assertIn('Desktop acceptance is separate', out.getvalue())
        self.assertIn('REVIEW xdg-review:', out.getvalue())

    def test_new_install_entrypoints_are_reviewed(self):
        paths = {p.name for p in audit.files(audit.HERE)}
        self.assertIn('release_install.py', paths)
        self.assertIn('fresh_activate.py', paths)
        self.assertIn('fresh_install.py', paths)

    def test_modified_payload_is_blocked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)/'source'
            shutil.copytree(audit.HERE, root,
                            ignore=shutil.ignore_patterns('.git', '__pycache__', 'fixtures', 'tests'))
            path = root/'payload/app/core/backend.py'
            path.write_bytes(path.read_bytes() + b'\n# changed after packaging\n')
            self.assertIn('Manifest does not match exact payload contents',
                          list(audit.integrity_problems(root)))


if __name__ == '__main__':
    unittest.main(verbosity=2)
