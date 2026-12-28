"""Filesystem and GTK transition regressions without systemd or a display."""
import contextlib
import fcntl
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import fresh_layout
import helpers
import installer
import release_lifecycle as lifecycle

APP = Path(__file__).resolve().parents[2]/'payload/app'
sys.path[:0] = [str(APP/folder) for folder in ('core','ui')]
import desktop_entries as desktop
import manage
import profile
import profile_delete
import profile_dashboard


class DesktopIntegrity(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='cf-desktop-integrity-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.project = self.root/'rc4'
        self.base = self.root/'xdg'
        self.apps = self.base/'applications'
        self.enterContext(patch.dict(os.environ, {'XDG_DATA_HOME':str(self.base)}))
        fresh_layout.stage_project(self.project)
        self.manager = self.apps/(desktop.APP+'.desktop')

    def test_uninstall_and_sync_share_nonblocking_lock(self):
        desktop.sync(self.project,self.base)
        with desktop.launcher_lock(self.apps):
            for operation in (desktop.sync,desktop.uninstall):
                with self.assertRaisesRegex(ValueError,'busy'):
                    operation(self.project,self.base)
        self.assertTrue(self.manager.exists())
        desktop.uninstall(self.project,self.base)
        self.assertFalse(self.manager.exists())

    def test_refresh_cannot_resurrect_removed_launchers(self):
        desktop.sync(self.project,self.base)
        desktop.uninstall(self.project,self.base)
        self.assertIsNone(desktop.sync(self.project,self.base,only_installed=True))
        self.assertFalse(self.manager.exists())
        self.assertTrue((self.project/'data/icons'/(desktop.APP+'.png')).is_file())

    def test_unlink_failure_not_reported_as_success(self):
        desktop.sync(self.project,self.base)
        original = Path.unlink
        def fail(path,*args,**kwargs):
            if path==self.manager:
                raise PermissionError('synthetic unlink denial')
            return original(path,*args,**kwargs)
        with patch.object(Path,'unlink',fail):
            with self.assertRaisesRegex(PermissionError,'denial'):
                desktop.uninstall(self.project,self.base)
        self.assertTrue(self.manager.exists())
        with self.assertRaisesRegex(ValueError,'Owned desktop entry remains'):
            installer.verify_no_desktop(self.project)

    def test_stale_owned_entry_and_foreign_entry_are_distinguished(self):
        desktop.sync(self.project,self.base)
        stale=self.apps/(desktop.PREFIX+'stale.desktop')
        foreign=self.apps/(desktop.PREFIX+'foreign.desktop')
        stale.write_text(desktop.entry(self.project,'stale',self.base))
        foreign.write_text('[Desktop Entry]\nName=Unrelated\n')
        with self.assertRaisesRegex(ValueError,'Owned desktop entry remains'):
            installer.verify_desktop(self.project)
        desktop.sync(self.project,self.base)
        self.assertFalse(stale.exists())
        desktop.uninstall(self.project,self.base)
        installer.verify_no_desktop(self.project)
        self.assertEqual(foreign.read_text(),'[Desktop Entry]\nName=Unrelated\n')

    def test_xdg_parent_alias_does_not_hide_entries_or_block_removal(self):
        desktop.sync(self.project,self.base)
        alias=self.root/'xdg-alias'
        alias.symlink_to(self.base,target_is_directory=True)
        with patch.dict(os.environ,{'XDG_DATA_HOME':str(alias)}):
            with self.assertRaisesRegex(ValueError,'Owned desktop entry remains'):
                installer.verify_no_desktop(self.project)
            desktop.uninstall(self.project,alias)
            installer.verify_no_desktop(self.project)

    def test_symlink_refusal_retains_public_error_contract(self):
        self.apps.mkdir(parents=True)
        other=self.root/'outside'
        other.write_text('leave unchanged')
        self.manager.symlink_to(other)
        for operation in (desktop.sync,desktop.uninstall):
            with self.assertRaisesRegex(ValueError,'unsafe'):
                operation(self.project,self.base)
        self.assertTrue(self.manager.is_symlink())
        self.assertEqual(other.read_text(),'leave unchanged')

    def test_unsafe_launcher_and_lock_are_not_followed(self):
        self.apps.mkdir(parents=True)
        other=self.root/'outside'
        other.write_text(desktop.entry(self.project,base=self.base))
        os.link(other,self.manager)
        with self.assertRaisesRegex(ValueError,'unsafe'):
            desktop.uninstall(self.project,self.base)
        self.assertTrue(other.exists())
        self.manager.unlink()
        lock=self.apps/'.castom-firefox-sync.lock'
        lock.unlink()
        os.mkfifo(lock,0o600)
        with self.assertRaisesRegex(ValueError,'Unsafe desktop integration lock'):
            desktop.sync(self.project,self.base)
        self.assertFalse(self.manager.exists())

    def test_disabled_check_rejects_stale_entries(self):
        desktop.sync(self.project,self.base)
        with patch.object(lifecycle.universal,'controller_state',return_value='existing'), \
             patch.object(lifecycle,'verify_controller',return_value={'active':False,'enabled':False}), \
             patch.object(installer,'flatpak_verify'):
            with self.assertRaisesRegex(ValueError,'Owned desktop entry remains'):
                lifecycle.check(self.project)
            desktop.uninstall(self.project,self.base)
            self.assertTrue(lifecycle.check(self.project))

    def test_failed_desktop_deactivation_reports_retry(self):
        with patch.object(installer.h,'lock',return_value=contextlib.nullcontext()), \
             patch.object(installer.rc2,'idle'), \
             patch.object(lifecycle,'root_action') as root, \
             patch.object(installer,'desktop',side_effect=ValueError('unlink denial')):
            with self.assertRaisesRegex(ValueError,'Retry --deactivate'):
                lifecycle.control(self.project,False)
            root.assert_called_once_with('runtime-disable',self.project)


class OfflinePublication(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='cf-lifecycle-integrity-')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.profiles=self.root/'profiles';self.profiles.mkdir()
        self.archives=self.root/'archives';self.archives.mkdir()
        self.token='demo--20261227T000000--abcdef123456'
        self.enterContext(patch.object(manage,'ROOT',self.profiles))
        self.enterContext(patch.object(manage,'ARCHIVE',self.archives))
        self.enterContext(patch.object(manage,'verified_files',return_value={}))
        self.enterContext(patch.object(manage,'validate_target'))
        self.enterContext(patch.object(manage,'identifier',return_value=self.token))

    def collide(self,source,destination):
        destination.mkdir()
        profile.rename_no_replace(source,destination)

    def test_restore_cannot_replace_late_empty_destination(self):
        source=self.archives/self.token;source.mkdir()
        (source/'cookies.sqlite').write_bytes(b'preserve')
        model=SimpleNamespace(name_check=profile.name_check,rename_no_replace=self.collide)
        with self.assertRaises(FileExistsError):
            manage.restore(model,self.token)
        self.assertEqual((source/'cookies.sqlite').read_bytes(),b'preserve')
        self.assertEqual(list((self.profiles/'demo').iterdir()),[])

    def test_archive_cannot_replace_late_empty_destination(self):
        source=self.profiles/'demo';source.mkdir()
        (source/'cookies.sqlite').write_bytes(b'preserve')
        model=SimpleNamespace(rename_no_replace=self.collide)
        with self.assertRaises(FileExistsError):
            manage.archive(model,'demo')
        self.assertEqual((source/'cookies.sqlite').read_bytes(),b'preserve')
        self.assertEqual(list((self.archives/self.token).iterdir()),[])

    def test_delete_staging_cannot_replace_late_empty_destination(self):
        source=self.profiles/'demo';source.mkdir()
        (source/'cookies.sqlite').write_bytes(b'preserve')
        stage=self.root/'deletion-stage'
        paths=SimpleNamespace(creation_lock_name='.create.lock',directory=lambda key:stage)
        model=SimpleNamespace(name_check=profile.name_check,rename_no_replace=self.collide)
        with patch.object(manage,'model',return_value=model), \
             patch.object(manage,'exclusive',return_value=contextlib.nullcontext()), \
             patch.object(manage,'Catalogue',return_value=SimpleNamespace(locked=contextlib.nullcontext)), \
             patch.object(profile_delete,'ActivePaths',return_value=paths):
            with self.assertRaises(FileExistsError):
                profile_delete.delete(manage,'delete','demo','demo')
        self.assertEqual((source/'cookies.sqlite').read_bytes(),b'preserve')
        self.assertEqual(list((stage/self.token).iterdir()),[])

    def test_installer_lock_rejects_hardlinks_and_contended_lock(self):
        lock=self.root/'castom-firefox-update.lock'
        lock.touch(mode=0o600)
        alias=self.root/'alias'
        os.link(lock,alias)
        with patch.object(helpers,'runtime_directory',return_value=self.root):
            with self.assertRaisesRegex(ValueError,'Invalid update lock'):
                with helpers.lock():
                    self.fail('hardlink accepted')
            alias.unlink()
            with open(lock,'r+b') as handle:
                fcntl.flock(handle,fcntl.LOCK_EX)
                with self.assertRaisesRegex(ValueError,'active'):
                    with helpers.lock():
                        self.fail('contended lock accepted')
            with helpers.lock():
                pass


class ManagerTransitions(unittest.TestCase):
    def test_start_stays_pending_until_browser_or_worker_completion(self):
        # The production Manager methods execute against a minimal GTK adapter;
        # no GI/display dependency or privileged service is required.
        from types import ModuleType
        gi=ModuleType('gi');gi.require_version=lambda *a:None
        repository=ModuleType('gi.repository')
        repository.Gtk=SimpleNamespace(Application=object)
        repository.Gio=SimpleNamespace()
        repository.GLib=SimpleNamespace(SOURCE_REMOVE=False)
        with patch.dict(sys.modules,{'gi':gi,'gi.repository':repository}):
            import manager
        app=manager.Manager.__new__(manager.Manager)
        app.pending={};app.require_controller=lambda:True
        app.remember_profile=Mock();app.message=Mock();app.render=Mock();app.refresh=Mock()
        jobs=[];app.work=lambda execute,done:jobs.append((execute,done))
        app.launch('start','demo')
        self.assertEqual(app.pending['demo'][0],'start')
        app.profiles={'demo':{'live':{'browser_present':False}}}
        app.update_pending()
        app.launch('start','demo')
        self.assertEqual(len(jobs),1)
        self.assertEqual(profile_dashboard.state(app.profiles['demo'],app.pending['demo']),'starting')
        app.profiles={'demo':{'live':{'browser_present':True,'services':{'browser':'active'}}}}
        app.update_pending()
        self.assertNotIn('demo',app.pending)
        # A browser whose network failed immediately still gets a usable Stop
        # action; a stale start worker cannot erase that new transition.
        app.launch('stop','demo')
        stop=app.pending['demo']
        jobs[0][1]('session ended',None)
        self.assertIs(app.pending['demo'],stop)
        jobs[1][1](None,'stop failed')
        self.assertNotIn('demo',app.pending)
        app.launch('start','demo')
        jobs[2][1](None,'startup failed')
        self.assertNotIn('demo',app.pending)


if __name__=='__main__':
    unittest.main(verbosity=2)
