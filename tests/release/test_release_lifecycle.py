"""Public RC4 maintenance paths over a real prepared application tree."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import fresh_layout
import installer
import release_install
import release_lifecycle as lifecycle


def published_payload(version='6.0'):
    """Read the exact frozen 6.0 payload (and its documented RC4 predecessor)."""
    if version not in ('6.0', '6.0-rc4'):
        raise ValueError('Unsupported fixture version')
    fixture = Path(__file__).resolve().parents[2]/'tests/fixtures/release-6.0-payload.tar.xz'
    values = {}
    with tarfile.open(fixture, 'r:xz') as archive:
        for entry in archive:
            path = Path(entry.name)
            if (not entry.isfile() or path.is_absolute() or '..' in path.parts
                    or entry.name in values):
                raise ValueError('Invalid historical fixture entry')
            values[entry.name] = (archive.extractfile(entry).read(), entry.mode)
    if version=='6.0-rc4':
        values['VERSION'] = (b'6.0-rc4\n',values['VERSION'][1])
    inventory = {name:hashlib.sha256(data).hexdigest() for name,(data,_) in values.items()}
    digest = hashlib.sha256(json.dumps(inventory,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    expected = {'6.0':'a94c3239b1aac7e8ddeda806493e5a177f65fc66d23d080f6856bf21edbad4da',
                '6.0-rc4':'ae9713860b046f06a00ae451357dc8e807dacc6eff1eb6d41b438410f02e7126'}
    if digest!=expected[version] or inventory not in lifecycle.revisions():
        raise ValueError('Historical fixture does not match the published payload')
    return values


class ReleaseLifecycle(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='cf-public-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.project = self.root/'rc4'
        fresh_layout.stage_project(self.project)
        self.enterContext(patch.dict(os.environ, {'XDG_DATA_HOME': str(self.root/'desktop'),
                                                 'PYTHONDONTWRITEBYTECODE': '1'}))

    def test_prepared_rc4_is_accepted_by_public_inspector_and_desktop_commands(self):
        version, fresh = installer.inspect(self.project)
        self.assertEqual(version[0], lifecycle.VERSION)
        self.assertTrue(fresh)
        installer.desktop(self.project, 'sync')
        entry = self.root/'desktop/applications/io.github.castomfirefox.Manager.desktop'
        self.assertIn(str(self.project/'app/ui/desktop_action.py'), entry.read_text())
        installer.desktop(self.project, 'uninstall')
        self.assertFalse(entry.exists())
        self.assertTrue(lifecycle.inspect(self.project)['current'])

    def test_exact_published_6_0_and_rc4_are_accepted_but_mixed_source_is_not(self):
        for version in ('6.0','6.0-rc4'):
            historical=published_payload(version)
            for rel in set(installer.rc2.M['payload'])-set(historical):
                (self.project/rel).unlink(missing_ok=True)
            for rel,(contents,mode) in historical.items():
                target=self.project/rel
                target.write_bytes(contents)
                target.chmod(mode)
            info=lifecycle.inspect(self.project)
            self.assertEqual(info['version'],version)
            self.assertFalse(info['current'])
            with self.assertRaisesRegex(ValueError,'update is available'):
                lifecycle.inspect(self.project,current=True)
        (self.project/'VERSION').write_bytes(lifecycle.VERSION)
        with self.assertRaisesRegex(ValueError,'Unknown or mixed'):
            lifecycle.inspect(self.project)

    def test_secret_service_dependency_check_reports_only_bus_ownership(self):
        import io
        for response, expected in (
                ('(true,)', 'Secret Service: (true,)'),
                ('(false,)', 'Secret Service: (false,)'),
                ('unexpected-response', 'WARN: Secret Service not verified')):
            output = io.StringIO()
            with patch.object(installer, 'run', return_value=response) as call, \
                 contextlib.redirect_stdout(output):
                installer.secret_service_check()
            call.assert_called_once_with(
                '/usr/bin/gdbus', 'call', '--session',
                '--dest', 'org.freedesktop.DBus',
                '--object-path', '/org/freedesktop/DBus',
                '--method', 'org.freedesktop.DBus.NameHasOwner',
                'org.freedesktop.secrets')
            self.assertTrue(output.getvalue().startswith(expected))
            self.assertNotIn('unexpected-response', output.getvalue())

    def restore_wayland_revision(self):
        def digest(inventory):
            return hashlib.sha256(json.dumps(inventory,sort_keys=True,
                                             separators=(',',':')).encode()).hexdigest()
        prior=next(r for r in lifecycle.revisions()
                   if digest(r)=='ebcc2ab354d54728c279931d815248747e5362655335078144e7930f004ed29e')
        current=installer.rc2.M['payload']
        self.assertEqual(set(current),set(prior))
        delta={name for name in prior if prior[name]!=current[name]}
        fixture=Path(__file__).resolve().parents[2]/'tests/fixtures/release-6.1.1-wayland-predecessor.tar.xz'
        seen=set()
        with tarfile.open(fixture,'r:xz') as archive:
            for entry in archive:
                self.assertTrue(entry.isfile())
                self.assertIn(entry.name,delta-seen)
                contents=archive.extractfile(entry).read()
                self.assertEqual(hashlib.sha256(contents).hexdigest(),prior[entry.name])
                (self.project/entry.name).write_bytes(contents)
                seen.add(entry.name)
        self.assertEqual(seen,delta)
        info=lifecycle.inspect(self.project)
        self.assertEqual(info['payload'],prior)
        self.assertEqual(info['version'],'6.1.1')
        self.assertFalse(info['current'])
        return prior

    def test_exact_wayland_6_1_1_is_recognized_but_mixed_is_not(self):
        self.restore_wayland_revision()
        with self.assertRaisesRegex(ValueError,'update is available'):
            lifecycle.inspect(self.project,current=True)
        changed='app/core/desktop_identity.py'
        (self.project/changed).write_bytes((installer.HERE/'payload'/changed).read_bytes())
        with self.assertRaisesRegex(ValueError,'Unknown or mixed'):
            lifecycle.inspect(self.project)

    def restore_first_icon_revision(self):
        # The first visual candidate was installed by the maintainer. Match
        # its entire inventory, not merely the unchanged 6.1.1 version string.
        def digest(inventory):
            return hashlib.sha256(json.dumps(inventory,sort_keys=True,
                                             separators=(',',':')).encode()).hexdigest()

        first=next(r for r in lifecycle.revisions()
                   if digest(r)=='9474a584d7c0b42e5fa21ec803f85cf66d0d9ce6169a1699f64dd71a36195151')
        current=self.restore_wayland_revision()
        for rel in set(current)-set(first):
            (self.project/rel).unlink()
        delta={name for name in first if first[name]!=current.get(name)}
        fixture=Path(__file__).resolve().parents[2]/'tests/fixtures/release-6.1.1-first-icons.tar.xz'
        seen=set()
        with tarfile.open(fixture,'r:xz') as archive:
            for entry in archive:
                self.assertTrue(entry.isfile())
                self.assertIn(entry.name,delta-seen)
                contents=archive.extractfile(entry).read()
                self.assertEqual(hashlib.sha256(contents).hexdigest(),first[entry.name])
                (self.project/entry.name).write_bytes(contents)
                seen.add(entry.name)
        self.assertEqual(seen,delta)
        info=lifecycle.inspect(self.project)
        self.assertEqual(info['payload'],first)
        self.assertEqual(info['version'],'6.1.1')
        self.assertFalse(info['current'])
        return first

    def test_exact_first_6_1_1_is_recognized_but_mixed_is_not(self):
        self.restore_first_icon_revision()
        with self.assertRaisesRegex(ValueError,'update is available'):
            lifecycle.inspect(self.project,current=True)
        changed='app/ui/ui_resources.py'
        (self.project/changed).write_bytes((installer.HERE/'payload'/changed).read_bytes())
        with self.assertRaisesRegex(ValueError,'Unknown or mixed'):
            lifecycle.inspect(self.project)

    def test_exact_6_1_and_rc2_remain_recognized_for_icon_upgrade(self):
        def digest(inventory):
            return hashlib.sha256(json.dumps(inventory, sort_keys=True,
                                             separators=(',', ':')).encode()).hexdigest()

        revisions = {digest(r): r for r in lifecycle.revisions()}
        rc2 = revisions['a528735c221be179f408bca4a36871ab40f083c1bd389659274fd8b099e2c4e1']
        prior = revisions['81abc3495c8e6b668620c869070e25aba27412ca579cdaa341f88850ebd84baa']
        current = self.restore_first_icon_revision()
        self.assertEqual(set(rc2), set(prior))
        self.assertEqual({name for name in prior if prior[name] != rc2[name]}, {'VERSION'})
        changed = {name for name in prior if prior[name] != current.get(name)}
        fixture = Path(__file__).resolve().parents[2]/'tests/fixtures/release-6.1-icon-predecessor.tar.xz'
        seen = set()
        for rel in set(current)-set(prior):
            (self.project/rel).unlink()
        with tarfile.open(fixture,'r:xz') as archive:
            for entry in archive:
                self.assertTrue(entry.isfile())
                self.assertIn(entry.name,changed)
                self.assertNotIn(entry.name,seen)
                contents=archive.extractfile(entry).read()
                self.assertEqual(hashlib.sha256(contents).hexdigest(),prior[entry.name])
                (self.project/entry.name).write_bytes(contents)
                seen.add(entry.name)
        self.assertEqual(seen,changed)
        for version,inventory in (('6.1',prior),('6.1-rc2',rc2)):
            (self.project/'VERSION').write_bytes((version+'\n').encode())
            info = lifecycle.inspect(self.project)
            self.assertEqual(info['version'],version)
            self.assertEqual(info['payload'],inventory)
            self.assertFalse(info['current'])
            with self.assertRaisesRegex(ValueError, 'update is available'):
                lifecycle.inspect(self.project,current=True)
        (self.project/'VERSION').write_bytes(lifecycle.VERSION)
        with self.assertRaisesRegex(ValueError,'Unknown or mixed'):
            lifecycle.inspect(self.project)

    def test_prepare_optional_browser_from_current_deployment_only(self):
        import fresh_flatpak
        with patch.object(installer.h,'lock',return_value=contextlib.nullcontext()), \
             patch.object(installer.rc2,'idle') as idle, \
             patch.object(fresh_flatpak,'install') as prepare, \
             patch.object(sys,'argv',['installer.py','--install-librewolf','--project',str(self.project)]):
            installer.main()
            idle.assert_called_once_with(self.project)
            prepare.assert_called_once_with(self.project,browser='librewolf')
            (self.project/'VERSION').write_bytes(b'6.0\n')
            with self.assertRaisesRegex(ValueError,'Unknown or mixed'):
                installer.main()
            prepare.assert_called_once()

    def test_published_pre_firefox_update_fix_remains_recognized(self):
        # Pin the complete published inventories, not a reconstruction from the
        # evolving development payload. This also rejects mixed revisions.
        def digest(inventory):
            return hashlib.sha256(json.dumps(inventory, sort_keys=True,
                                             separators=(',', ':')).encode()).hexdigest()
        revisions = {digest(r): r for r in lifecycle.revisions()}
        rc4 = revisions['d54edf9be6f895d050909e308072dadabb4b5426e40afb33ce7a10a7f73245f8']
        prior = revisions['919c206f46f5aea0a95a6b06c5af00b05afd83ef6a5947305b3b14e3f1d6d52c']
        self.assertEqual(set(rc4), set(prior))
        self.assertEqual({name for name in rc4 if rc4[name] != prior[name]},
                         {'app/updates/updates.py'})

    def test_all_public_commands_resolve_existing_rc4_at_the_same_path(self):
        checkout = self.root/'checkout'
        checkout.mkdir(mode=0o700)
        with patch.object(installer, 'HERE', checkout), patch.object(installer, 'dependencies', return_value=[]):
            self.assertEqual(lifecycle.default_project(), self.project)
            with patch.object(release_install, 'install') as install, patch.object(sys, 'argv', ['installer.py', '--plan']):
                installer.main()
                self.assertEqual(install.call_args.args[0], self.project)
            with patch.object(lifecycle, 'check') as check, patch.object(sys, 'argv', ['installer.py', '--check']):
                installer.main()
                check.assert_called_once_with(self.project)
            with patch.object(lifecycle, 'control') as control, patch.object(sys, 'argv', ['installer.py', '--deactivate']):
                installer.main()
                control.assert_called_once_with(self.project, False)

    def test_deactivate_and_reactivate_keep_user_data_and_use_runtime_commands(self):
        sentinel = self.project/'data/profiles/preserved'
        sentinel.write_bytes(b'keep')
        root_calls = []
        with patch.object(installer.h, 'lock', return_value=contextlib.nullcontext()), \
             patch.object(installer.rc2, 'idle'), \
             patch.object(lifecycle, 'root_action', side_effect=lambda *a: root_calls.append(a)):
            lifecycle.control(self.project, True)
            lifecycle.control(self.project, False)
        self.assertEqual([call[0] for call in root_calls], ['runtime-enable', 'runtime-disable'])
        self.assertEqual(sentinel.read_bytes(), b'keep')

    def test_public_desktop_command_does_not_reactivate_disabled_installation(self):
        state={'active':False,'enabled':False}
        with patch.object(installer.h,'lock',return_value=contextlib.nullcontext()), \
             patch.object(installer.rc2,'idle'), \
             patch.object(lifecycle,'verify_controller',return_value=state), \
             patch.object(installer,'desktop') as desktop, \
             patch.object(sys,'argv',['installer.py','--desktop','--project',str(self.project)]):
            with self.assertRaisesRegex(ValueError,'use --reactivate'):
                installer.main()
            desktop.assert_not_called()

    def test_unknown_python_source_is_refused_but_generated_cache_is_tolerated(self):
        cache = self.project/'app/core/__pycache__'
        cache.mkdir(mode=0o700)
        (cache/'profile.cpython-311.pyc').write_bytes(b'generated cache')
        self.assertTrue(lifecycle.inspect(self.project)['current'])
        (cache/'unexpected.py').write_text('pass\n')
        with self.assertRaisesRegex(ValueError, 'mixed application revision'):
            lifecycle.inspect(self.project)

    def test_existing_install_with_profiles_is_verified_without_fresh_preparation(self):
        (self.project/'data/profiles/example').mkdir(mode=0o700)
        state = {'sources': lifecycle.runtime_stage.root_setup().RUNTIME_PINS,
                 'active': False, 'enabled': False}
        with patch.object(release_install.universal, 'environment', return_value={'distro': 'ubuntu'}), \
             patch.object(release_install.universal, 'preflight'), \
             patch.object(release_install.universal, 'controller_state', return_value='existing'), \
             patch.object(installer.h, 'lock', return_value=contextlib.nullcontext()), \
             patch.object(installer.rc2, 'idle'), \
             patch.object(lifecycle, 'verify_controller', return_value=state), \
             patch.object(installer, 'flatpak_verify'), \
             patch.object(release_install.fresh_install, 'prepare') as prepare, \
             patch.object(installer, 'desktop') as desktop:
            release_install.install(self.project)
            prepare.assert_not_called()
            desktop.assert_not_called()
        self.assertTrue((self.project/'data/profiles/example').is_dir())

    def test_plan_lists_missing_packages_without_running_them(self):
        target = self.root/'new'
        commands = [['/usr/bin/sudo', '/usr/bin/apt-get', 'install', 'flatpak']]
        with patch.object(release_install.universal, 'environment', return_value={'distro': 'ubuntu'}), \
             patch.object(release_install.universal, 'preflight'), \
             patch.object(release_install.universal, 'controller_state', return_value='absent'), \
             patch.object(release_install.universal, 'desktop_report'), \
             patch.object(release_install.universal, 'missing_packages', return_value=['flatpak']), \
             patch.object(release_install.universal, 'commands_for', return_value=commands), \
             patch.object(release_install.subprocess, 'run') as command:
            release_install.install(target, plan=True)
            command.assert_not_called()
        self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
