"""Exercise published RC4 source upgrades and recovery across both helpers.

Files, manifests, trust records and journals are real. Only privileged host
ownership, systemd/BPF operations and desktop publication use a test adapter.
"""
import contextlib
import json
import os
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

import application_update as update
import installer
import release_lifecycle as lifecycle
from tests.runtime import test_runtime_lifecycle as root_fixture
from tests.release.test_release_lifecycle import published_payload
from project_paths import DIRECTORIES, LAYOUT_BYTES, LAYOUT_MARKER


class ApplicationUpdate(unittest.TestCase):
    def setUp(self):
        self.host = root_fixture.RuntimeLifecycle(methodName='runTest')
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        self.project = self.host.project
        data = self.project/'data'
        for rel in DIRECTORIES.values():
            (data/rel).mkdir(mode=0o700, parents=True, exist_ok=True)
        for path in data.rglob('*'):
            if path.is_dir():
                path.chmod(0o700)
        self.host.write(data/LAYOUT_MARKER, LAYOUT_BYTES)
        self.host.write(data/'state/install/fresh-install.json', update.runtime.canonical(
            {'origin': 'fresh', 'uid': self.host.uid}))
        payload = {}
        pins = self.host.setup.cache_repair_pins()[0]
        with tarfile.open(installer.HERE/'tests/fixtures/rc4-cache-402ef12.tar.xz', 'r:xz') as archive:
            for entry in archive:
                self.assertTrue(entry.isfile())
                path = Path(entry.name)
                self.assertNotIn('..', path.parts)
                value = archive.extractfile(entry).read()
                if path.parts[0] == 'payload':
                    rel = str(Path(*path.parts[1:]))
                    payload[rel] = update.runtime.sha(value)
                    target = self.project/rel
                else:
                    self.assertEqual(path.parts[0], 'controller')
                    self.assertEqual(update.runtime.sha(value), pins[path.name])
                    target = data/'system/controller'/path.name
                update.mkdirs(self.project, str(target.parent.relative_to(self.project)))
                self.host.write(target, value, entry.mode)
        self.assertIn(payload, lifecycle.revisions(), 'Fixture must be one published payload revision')
        self.old_payload = payload
        self.old_record = update.runtime.build_record(self.project, self.host.uid, pins, self.host.digest)
        self.host.record = self.old_record
        self.host.materialized = self.old_record
        self.host.write(self.host.unit, update.runtime.render_unit(
            self.old_record, self.host.code, self.host.setup.BOOTSTRAP_PIN), 0o644)
        self.host.loaded = self.host.unit.read_bytes()
        self.sentinel = data/'profiles/example/cookies.sqlite'
        self.sentinel.parent.mkdir(mode=0o700)
        self.host.write(self.sentinel, b'profile-data-must-survive\x00')
        self.events = []
        self.old_api_unavailable = False
        self.enterContext(patch.object(installer.h, 'lock', return_value=contextlib.nullcontext()))
        self.enterContext(patch.object(installer.rc2, 'idle'))
        self.enterContext(patch.object(lifecycle, 'root_state', side_effect=lambda p: self.host.state()))
        self.enterContext(patch.object(lifecycle, 'root_action', side_effect=self.root_action))
        self.desktop = self.enterContext(patch.object(installer, 'desktop'))

    def root_action(self, action, project, *args, **kwargs):
        self.assertEqual(project, self.project)
        self.events.append(action)
        setup = self.host.setup
        if action == 'runtime-prepare':
            self.assertEqual(lifecycle.inspect(project, allow_pending=True)['payload'], self.old_payload)
            return setup.prepare_runtime_upgrade(project, self.host.uid, *args)
        if action == 'runtime-upgrade':
            return setup.upgrade_runtime(project, self.host.uid, *args)
        if action == 'runtime-recover':
            return setup.recover_runtime_upgrade(project, self.host.uid, *args)
        if action == 'runtime-abort':
            return setup.abort_runtime_upgrade(project, self.host.uid, *args)
        if action == 'runtime-verify':
            record = lifecycle.record_from_state(project, self.host.state())
            if self.old_api_unavailable and record == self.old_record:
                raise ValueError('Old controller API unavailable')
            self.host.bootstrap.verify_artifacts(record)
            self.assertEqual(record, self.host.materialized)
            return
        raise AssertionError('Unexpected root action: ' + action)

    def prepare_transaction(self):
        info = lifecycle.inspect(self.project)
        journal = update.snapshot(self.project, info, self.host.state())
        self.root_action('runtime-prepare', self.project, journal['authorization_sha256'])
        update.save(self.project, journal, 'publishing')
        return journal

    def assert_data_retained(self):
        self.assertEqual(self.sentinel.read_bytes(), b'profile-data-must-survive\x00')
        self.assertEqual(self.sentinel.stat().st_mode & 0o777, 0o600)

    def test_published_revision_updates_payload_and_both_controller_fixes(self):
        update.upgrade(self.project)
        self.assertTrue(lifecycle.inspect(self.project)['current'])
        self.assertEqual(self.host.state()['sources'], self.host.setup.RUNTIME_PINS)
        self.assertTrue(self.host.state()['active'])
        self.assertTrue(self.host.state()['enabled'])
        self.assertIsNone(self.host.state()['pending'])
        self.assertFalse(update.journal_path(self.project).exists())
        self.assertLess(self.events.index('runtime-prepare'), self.events.index('runtime-upgrade'))
        self.desktop.assert_called_once_with(self.project, 'sync', allow_pending=True)
        self.assert_data_retained()

    def test_source_only_upgrade_preserves_current_controller_authorization(self):
        # The installed RC4 may have the latest controller pins but an older
        # application payload. Updating only its source must be recoverable.
        for name in update.runtime.SOURCE_FILES:
            content = update.runtime_stage.source(name).read_bytes()
            self.host.write(self.project/'data/system/controller'/name, content)
        current_record = update.runtime.build_record(
            self.project, self.host.uid, self.host.setup.RUNTIME_PINS,
            self.host.digest)
        self.old_record = current_record
        self.host.record = current_record
        self.host.materialized = current_record
        self.host.write(self.host.unit, update.runtime.render_unit(
            current_record, self.host.code, self.host.setup.BOOTSTRAP_PIN), 0o644)
        self.host.loaded = self.host.unit.read_bytes()
        before = self.host.state()

        update.upgrade(self.project)

        after = self.host.state()
        self.assertTrue(lifecycle.inspect(self.project)['current'])
        self.assertEqual(after['authorization_sha256'], before['authorization_sha256'])
        self.assertEqual(after['sources'], self.host.setup.RUNTIME_PINS)
        self.assertEqual(after['active_sha256'], before['active_sha256'])
        self.assertEqual(after['previous_sha256'], before['previous_sha256'])
        self.assertTrue(after['active'])
        self.assertTrue(after['enabled'])
        self.assertIsNone(after['pending'])
        self.assertFalse(update.journal_path(self.project).exists())
        self.assert_data_retained()

    def test_exact_6_0_to_development_version_preserves_current_controller_and_data(self):
        historical = published_payload()
        for rel in self.old_payload.keys() - historical.keys():
            (self.project/rel).unlink()
        for rel,(contents,mode) in historical.items():
            update.mkdirs(self.project,str(Path(rel).parent))
            self.host.write(self.project/rel,contents,0o700 if mode & 0o100 else 0o600)
        self.old_payload = lifecycle.inspect(self.project)['payload']
        self.assertEqual(lifecycle.inspect(self.project)['version'], '6.0')
        for name in update.runtime.SOURCE_FILES:
            self.host.write(self.project/'data/system/controller'/name,
                            update.runtime_stage.source(name).read_bytes())
        current = update.runtime.build_record(self.project,self.host.uid,self.host.setup.RUNTIME_PINS,self.host.digest)
        self.old_record = self.host.record = self.host.materialized = current
        self.host.write(self.host.unit, update.runtime.render_unit(current,self.host.code,self.host.setup.BOOTSTRAP_PIN),0o644)
        self.host.loaded=self.host.unit.read_bytes()
        before=self.host.state()
        update.upgrade(self.project)
        after=self.host.state()
        self.assertEqual(lifecycle.inspect(self.project,current=True)['version'],lifecycle.VERSION.decode().strip())
        for field in ('authorization_sha256','active_sha256','previous_sha256','active','enabled'):
            self.assertEqual(before[field],after[field])
        self.assertFalse(update.journal_path(self.project).exists())
        self.assert_data_retained()

    def test_controller_only_upgrade_with_current_payload_preserves_data(self):
        # A reviewed root revision can change without altering any application
        # payload bytes. This must not trip the already-current fast path.
        current_payload = installer.rc2.M['payload']
        for rel in self.old_payload.keys() - current_payload.keys():
            (self.project/rel).unlink()
        for rel in current_payload:
            source = installer.HERE/'payload'/rel
            update.mkdirs(self.project, str(Path(rel).parent))
            self.host.write(self.project/rel, source.read_bytes(),
                            0o700 if source.stat().st_mode & 0o100 else 0o600)
        self.old_payload = current_payload
        self.assertTrue(lifecycle.inspect(self.project)['current'])
        before = self.host.state()
        update.upgrade(self.project)
        after = self.host.state()
        self.assertIn('runtime-prepare', self.events)
        self.assertIn('runtime-upgrade', self.events)
        self.assertNotEqual(before['authorization_sha256'], after['authorization_sha256'])
        self.assertEqual(after['sources'], self.host.setup.RUNTIME_PINS)
        self.assertEqual(after['active_sha256'], before['active_sha256'])
        self.assertEqual(after['previous_sha256'], before['previous_sha256'])
        self.assertTrue(after['active'])
        self.assertTrue(after['enabled'])
        self.assertIsNone(after['pending'])
        self.assertFalse(update.journal_path(self.project).exists())
        self.assertEqual(lifecycle.inspect(self.project)['payload'], current_payload)
        self.assert_data_retained()

    def test_root_failure_restores_old_application_and_service(self):
        self.host.fail_materialize = True
        with self.assertRaisesRegex(ValueError, 'materialization failure'):
            update.upgrade(self.project)
        self.assertEqual(lifecycle.inspect(self.project)['payload'], self.old_payload)
        self.assertEqual(lifecycle.record_from_state(self.project, self.host.state()), self.old_record)
        self.assertTrue(self.host.state()['active'])
        self.assertTrue(self.host.state()['enabled'])
        self.assertIsNone(self.host.state()['pending'])
        self.assertFalse(update.journal_path(self.project).exists())
        self.desktop.assert_not_called()
        self.assert_data_retained()

    def test_recognized_revision_can_be_repaired_when_old_rpc_is_unavailable(self):
        self.old_api_unavailable = True
        update.upgrade(self.project)
        self.assertTrue(lifecycle.inspect(self.project)['current'])
        self.assertTrue(self.host.state()['active'])
        self.assertEqual(self.host.state()['sources'], self.host.setup.RUNTIME_PINS)
        self.assert_data_retained()

    def test_recover_after_partial_user_source_publication(self):
        journal = self.prepare_transaction()
        target = self.project/'data/system/controller/daemon.py'
        installer.h.write(target, (update.runtime_stage.source('daemon.py').read_bytes(), 0o600))
        (self.project/'app/updates/update_guard.py').unlink()
        update.recover(self.project)
        self.assertEqual(lifecycle.inspect(self.project)['payload'], self.old_payload)
        self.assertTrue(self.host.state()['active'])
        self.assertIsNone(self.host.state()['pending'])
        self.assertEqual(json.loads((update.transaction_directory(self.project, journal)/'result.json').read_text())['result'], 'restored')
        self.assert_data_retained()

    def test_process_interruption_before_source_rename_is_recoverable(self):
        journal = self.prepare_transaction()
        rel = 'app/core/client.py'
        target = update.transaction_directory(self.project, journal)/'new'/rel
        value = target.read_bytes(), journal['new_files'][rel]['mode']
        child = os.fork()
        if child == 0:
            # os._exit bypasses finally, like a killed updater process.
            os.replace = lambda *args: os._exit(92)
            update.write_source(self.project, journal, rel, value)
            os._exit(93)
        _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 92)
        orphan = update.temporary_source(self.project, journal, rel)
        self.assertTrue(orphan.exists())
        update.recover(self.project)
        self.assertFalse(orphan.exists())
        self.assertEqual(lifecycle.inspect(self.project)['payload'], self.old_payload)
        self.assertTrue(self.host.state()['active'])
        self.assertIsNone(self.host.state()['pending'])
        self.assert_data_retained()

    def test_recover_after_root_commit_finishes_without_reverting_disabled_state(self):
        self.host.active = 'inactive'
        self.host.enabled = 'disabled'
        journal = self.prepare_transaction()
        update.publish(self.project, journal, 'new')
        update.save(self.project, journal, 'committing')
        self.root_action('runtime-upgrade', self.project, journal['authorization_sha256'])
        update.recover(self.project)
        self.assertTrue(lifecycle.inspect(self.project)['current'])
        self.assertFalse(self.host.state()['active'])
        self.assertFalse(self.host.state()['enabled'])
        self.desktop.assert_called_once_with(self.project, 'uninstall', allow_pending=True)
        self.assert_data_retained()

    def test_recover_respects_disable_after_root_commit(self):
        journal = self.prepare_transaction()
        update.publish(self.project, journal, 'new')
        update.save(self.project, journal, 'committing')
        self.root_action('runtime-upgrade', self.project, journal['authorization_sha256'])
        self.host.active = 'inactive'
        self.host.enabled = 'disabled'
        update.recover(self.project)
        self.desktop.assert_called_once_with(self.project, 'uninstall', allow_pending=True)
        self.assertFalse(update.journal_path(self.project).exists())
        self.assert_data_retained()

    def test_desktop_failure_after_commit_keeps_recoverable_journal(self):
        self.desktop.side_effect = ValueError('synthetic desktop write failure')
        with self.assertRaisesRegex(ValueError,'desktop write failure'):
            update.upgrade(self.project)
        self.assertTrue(self.host.state()['active'])
        self.assertIsNone(self.host.state()['pending'])
        self.assertEqual(update.load(self.project)['phase'],'committed')
        self.assertTrue(lifecycle.inspect(self.project,allow_pending=True)['current'])
        self.desktop.side_effect = None
        self.desktop.reset_mock()
        update.recover(self.project)
        self.desktop.assert_called_once_with(self.project,'sync',allow_pending=True)
        self.assertFalse(update.journal_path(self.project).exists())
        self.assert_data_retained()

    def test_external_source_edit_is_retained_and_requires_review(self):
        self.prepare_transaction()
        target = self.project/'app/core/client.py'
        installer.h.write(target, (b'local edit\n', 0o600))
        with self.assertRaisesRegex(ValueError, 'changed outside'):
            update.recover(self.project)
        self.assertEqual(target.read_bytes(), b'local edit\n')
        self.assertFalse(self.host.state()['active'])
        self.assertIsNotNone(self.host.state()['pending'])
        self.assertTrue(update.journal_path(self.project).exists())
        self.assert_data_retained()

    def test_journal_cannot_redirect_restoration_to_other_files(self):
        journal = self.prepare_transaction()
        journal['old_files']['../../outside'] = None
        update.save(self.project, journal, 'publishing')
        before = self.host.unit.read_bytes()
        with self.assertRaisesRegex(ValueError, 'inventory'):
            update.recover(self.project)
        self.assertEqual(self.host.unit.read_bytes(), before)
        self.assert_data_retained()


if __name__ == '__main__':
    unittest.main(verbosity=2)
