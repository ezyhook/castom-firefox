"""CF-011 candidate trust-boundary tests; no host service changes."""
import base64
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import trusted_runtime as r


class TrustedRuntime(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='cf-trust-')
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name).resolve()/'project'
        self.project.mkdir(mode=0o700)
        self.data = self.project/'data'
        self.data.mkdir(mode=0o700)
        for name in ('system', 'system/controller', 'config', 'bin'):
            (self.data/name).mkdir(mode=0o700)
        self.uid = os.getuid()
        if self.uid == 0:
            import pwd
            self.uid = pwd.getpwnam('nobody').pw_uid
        self.sources = {name: ('fixture ' + name).encode() for name in r.SOURCE_FILES}
        self.sources['bootstrap.py']=Path(r.__file__).read_bytes()
        self.pins = {name: r.sha(content) for name, content in self.sources.items()}
        for name, content in self.sources.items():
            self.write('system/controller/'+name, content)
        self.binary = bytearray(100)
        self.binary[:6] = b'\x7fELF\x02\x01'
        self.binary[18:20] = b'\x3e\x00'
        self.binary = bytes(self.binary)
        self.digest = r.sha(self.binary)
        self.write('bin/'+self.digest, self.binary)
        self.write('config/controller.json', r.config_bytes(self.project, self.uid))
        if os.getuid() == 0:
            for path in (self.project, *self.project.rglob('*')):
                os.chown(path, self.uid, -1)
        self.record = r.build_record(self.project, self.uid, self.pins, self.digest)

    def write(self, name, data):
        path = self.data/name
        path.write_bytes(data)
        path.chmod(0o600)
        if os.getuid() == 0:
            os.chown(path, self.uid, -1)
        return path

    def test_exact_persistent_layout(self):
        files = r.verify_artifacts(self.record)
        self.assertEqual(files['controller/daemon.py'][0], self.sources['daemon.py'])
        self.assertEqual(files['bin/sing-box'], (self.binary, 0o755))
        self.assertEqual(files['controller.json'][0], r.config_bytes(self.project, self.uid))
        self.assertEqual(r.BIN, Path('/var/cache/castom-firefoxd/trusted/bin/sing-box'))
        self.assertEqual(r.CONF, Path('/var/cache/castom-firefoxd/trusted/controller.json'))

    def test_pin_mismatch(self):
        self.write('system/controller/daemon.py', b'tampered')
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            r.verify_artifacts(self.record)

    def test_config_cannot_rebind_project_or_uid(self):
        fake = r.canonical({'project': '/other', 'uid': self.uid})
        self.write('config/controller.json', fake)
        with self.assertRaises(ValueError):
            r.verify_artifacts(self.record)
        trust = dict(self.record, config=r.sha(fake))
        with self.assertRaisesRegex(ValueError, 'differs from authorization'):
            r.verify_artifacts(trust)

    def test_file_symlink_refused(self):
        path = self.data/'system/controller/daemon.py'
        path.unlink()
        path.symlink_to(self.data/'system/controller/admin.py')
        with self.assertRaises((ValueError, OSError)):
            r.verify_artifacts(self.record)

    def test_parent_symlink_refused(self):
        directory = self.data/'system/controller'
        directory.rename(directory.with_name('other'))
        directory.symlink_to(directory.with_name('other'), target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            r.verify_artifacts(self.record)

    def test_project_symlink_refused(self):
        alias = self.project.with_name('alias')
        alias.symlink_to(self.project, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            r.verify_artifacts(dict(self.record, project=str(alias)))

    def test_nonregular_inode_not_opened_for_read(self):
        path = self.data/'system/controller/daemon.py'
        path.unlink()
        os.mkfifo(path, mode=0o600)
        with self.assertRaisesRegex(ValueError, 'Unsafe artifact'):
            r.verify_artifacts(self.record)

    def test_hardlink_refused(self):
        os.link(self.data/'system/controller/daemon.py', self.data/'hardlink')
        with self.assertRaisesRegex(ValueError, 'Unsafe artifact'):
            r.verify_artifacts(self.record)

    def test_public_artifacts_and_directories_refused(self):
        path = self.data/'system/controller/daemon.py'
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'Unsafe artifact'):
            r.verify_artifacts(self.record)
        path.chmod(0o600)
        (self.data/'system').chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'Unsafe artifact directory'):
            r.verify_artifacts(self.record)

    def test_wrong_elf_even_if_pinned(self):
        data = b'not ELF' * 20
        digest = r.sha(data)
        self.write('bin/'+digest, data)
        with self.assertRaisesRegex(ValueError, 'ELF'):
            r.verify_artifacts(dict(self.record, active=digest))

    def test_previous_rollback_must_also_be_verified(self):
        old = self.binary[:-1] + b'x'
        digest = r.sha(old)
        path = self.write('bin/'+digest, old)
        trust = dict(self.record, previous=digest)
        self.assertEqual(r.verify_artifacts(trust)['bin/sing-box.previous'][0], old)
        path.unlink()
        with self.assertRaises(OSError):
            r.verify_artifacts(trust)

    def test_invalid_pins_and_paths(self):
        for changes in ({'active': '../x'}, {'uid': True}, {'project': '/tmp/../other'},
                        {'project': '//other'}, {'project': '/with space'}, {'previous': self.digest},
                        {'sources': {'../evil.py': self.digest}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                r.validate_record(dict(self.record, **changes))

    def test_unit_contains_only_root_trust_and_runtime_execution(self):
        code = Path(r.__file__).read_bytes()
        unit = r.render_unit(self.record, code, r.sha(code)).decode()
        self.assertIn('ExecStart=/usr/bin/python3 -I -B /var/cache/castom-firefoxd/trusted/controller/daemon.py', unit)
        self.assertNotIn('/usr/local/lib/', unit)
        self.assertNotIn('/etc/castom-firefoxd-v52.json', unit)
        self.assertNotIn('EnvironmentFile=', unit)
        self.assertIn(base64.b64encode(code).decode(), unit)
        encoded = next(x.split('=', 2)[2] for x in unit.splitlines() if x.startswith('Environment=CF_TRUST='))
        self.assertEqual(json.loads(base64.b64decode(encoded)), self.record)

    def test_bootstrap_pin_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'Bootstrap SHA-256 mismatch'):
            r.render_unit(self.record, b'not approved', '0'*64)

    def test_no_root_write_to_user_project(self):
        before = {str(p.relative_to(self.project)): (p.read_bytes(), p.stat().st_mode)
                  for p in self.project.rglob('*') if p.is_file()}
        r.verify_artifacts(self.record)
        after = {str(p.relative_to(self.project)): (p.read_bytes(), p.stat().st_mode)
                 for p in self.project.rglob('*') if p.is_file()}
        self.assertEqual(before, after)

    @unittest.skipUnless(os.getuid() == 0, 'Root-only runtime simulation')
    def test_runtime_publish_and_failed_verification_preserves_old_copy(self):
        # Materialized executables require a protected executable filesystem;
        # /run can be mounted noexec, including on the CI runner.
        with tempfile.TemporaryDirectory(prefix='cf-trust-', dir='/var/cache') as temp:
            runtime = Path(temp)
            def compile_fixture(path):
                (path/'filter.o').write_bytes(b'fake BPF object, never loaded')
                (path/'filter.o').chmod(0o644)
            with patch.object(r, 'compile_bpf', side_effect=compile_fixture):
                target = r.materialize(self.record, runtime)
                self.assertEqual((target/'bin/sing-box').read_bytes(), self.binary)
                self.assertEqual((target/'bin/sing-box').stat().st_uid, 0)
                self.assertEqual(stat.S_IMODE((target/'controller.json').stat().st_mode), 0o600)
                self.assertEqual(json.loads((target/'trust.json').read_text()), self.record)
                old = (target/'controller/daemon.py').read_bytes()
                r.materialize(self.record, runtime)  # Atomic exchange on restart
                self.write('system/controller/daemon.py', b'tampered')
                with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                    r.materialize(self.record, runtime)
                self.assertEqual((target/'controller/daemon.py').read_bytes(), old)

    @unittest.skipUnless(os.getuid() == 0, 'Root-only runtime simulation')
    def test_restart_reuses_exact_runtime_and_refuses_exchange_with_sessions(self):
        with tempfile.TemporaryDirectory(prefix='cf-trust-', dir='/var/cache') as temp:
            runtime = Path(temp)
            def compile_fixture(path):
                (path/'filter.o').write_bytes(b'fake BPF object, never loaded')
                (path/'filter.o').chmod(0o644)
            with patch.object(r, 'compile_bpf', side_effect=compile_fixture) as compile:
                target = r.materialize(self.record, runtime)
                (runtime/'runs').mkdir(mode=0o755)
                (runtime/'runs/demo').mkdir(mode=0o700)
                self.assertEqual(r.materialize(self.record, runtime), target)
                self.assertEqual(compile.call_count, 1)
                old = (target/'controller/daemon.py').read_bytes()
                other = self.binary[:-1] + b'x'
                digest = r.sha(other)
                self.write('bin/'+digest, other)
                with self.assertRaisesRegex(ValueError, 'session markers remain'):
                    r.materialize(dict(self.record, active=digest), runtime)
                self.assertEqual((target/'controller/daemon.py').read_bytes(), old)
                self.assertEqual((target/'bin/sing-box').read_bytes(), self.binary)
                self.assertEqual(compile.call_count, 1)
                # Root-only accidental corruption must also prevent reuse.
                (target/'controller/filter.o').write_bytes(b'damaged')
                with self.assertRaisesRegex(ValueError, 'session markers remain'):
                    r.materialize(self.record, runtime)
                (runtime/'runs/demo').rmdir()
                r.materialize(self.record, runtime)
                self.assertEqual(compile.call_count, 2)
                self.assertEqual((target/'controller/filter.o').read_bytes(), b'fake BPF object, never loaded')

    @unittest.skipUnless(os.getuid() == 0, 'Root-only runtime simulation')
    def test_wrong_artifact_owner(self):
        os.chown(self.data/'system/controller/daemon.py', 0, -1)
        with self.assertRaisesRegex(ValueError, 'Unsafe artifact'):
            r.verify_artifacts(self.record)

    @unittest.skipUnless(os.getuid() == 0, 'Root-only runtime simulation')
    def test_user_writable_runtime_parent_refused(self):
        with tempfile.TemporaryDirectory(prefix='cf-trust-', dir='/run') as temp:
            root = Path(temp)
            root.chmod(0o777)
            with self.assertRaisesRegex(ValueError, 'Unsafe trusted directory'):
                r.materialize(self.record, root)


if __name__ == '__main__':
    unittest.main(verbosity=2)
