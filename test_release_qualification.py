"""Offline regression of the exact-artifact runner; never operate on real services."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import build_release
from experiments.release import qualify as q


class Qualification(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='cf-qualify-test-')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.project=self.root/'rc4'
        self.work=self.root/'report'
        self.work.mkdir(mode=0o700)
        self.args=argparse.Namespace(project=self.project,commit='a'*40,sha256='b'*64,
                                     mode='upgrade',tester='operator')
        self.enterContext(patch.object(q,'environment',return_value='Ubuntu test adapter'))
        self.runner=q.Run(self.args,'6.0',self.root/'installer',self.work)

    def test_all_seventeen_keys_and_explicit_partial_gate(self):
        self.assertEqual(set(q.REQUIRED),set(build_release.SCENARIOS))
        self.assertEqual(set(q.aggregate({}).values()),{'not-run'})
        steps={name:'passed' for values in q.REQUIRED.values() for name in values}
        self.assertEqual(set(q.aggregate(steps).values()),{'passed'})
        for status in ('not-run','failed','inconclusive'):
            steps['fault-tun']=status
            self.assertEqual(q.aggregate(steps)['managed-tun'],status)
            self.assertEqual(q.aggregate(steps)['fail-closed'],status)
            self.assertEqual(q.aggregate(steps)['http3-fallback-recovery'],status)
        self.runner.steps.update(steps)
        self.runner.save()
        report=json.loads(self.runner.summary_path.read_text())
        with self.assertRaisesRegex(ValueError,'Unverified'):
            build_release.validate_acceptance(report,'b'*64,'6.0')

    def test_report_resume_binds_identity_and_reserves_same_names(self):
        self.runner.steps['deployment']='passed';self.runner.save()
        same=q.Run(self.args,'6.0',self.root/'new-unpack',self.work)
        self.assertEqual(same.names,self.runner.names)
        self.assertEqual(same.steps,{'deployment':'passed'})
        different=argparse.Namespace(**vars(self.args));different.sha256='c'*64
        with self.assertRaisesRegex(RuntimeError,'another candidate'):
            q.Run(different,'6.0',self.root/'new-unpack',self.work)
        self.assertEqual(self.runner.summary_path.stat().st_mode & 0o777,0o600)

    def test_runner_does_not_convert_failure_or_pause_to_pass(self):
        self.assertFalse(self.runner.step('policy',Mock(side_effect=q.Inconclusive('no response'))))
        self.assertEqual(self.runner.steps['policy'],'inconclusive')
        with self.assertRaises(q.Pause):
            self.runner.step('paired-network',Mock(side_effect=RuntimeError('test failed')),critical=True)
        self.assertEqual(self.runner.steps['paired-network'],'failed')
        with self.assertRaises(q.Pause):
            self.runner.step('reboot',Mock(side_effect=q.Pause('reboot')))
        self.assertEqual(self.runner.steps['reboot'],'not-run')
        self.assertNotEqual(q.aggregate(self.runner.steps)['managed-tun'],'passed')

    def test_no_privileged_cleanup_of_working_profile(self):
        with patch.object(self.runner,'sudo') as sudo:
            with self.assertRaisesRegex(RuntimeError,'non-test'):
                self.runner.idle('release-test')
            sudo.assert_not_called()

    def test_fault_targets_only_selected_disposable_profile(self):
        unit='castom-firefox4-browser-release-test-abcdefabcdefabcdefabcdef.service'
        with patch.object(q,'capture',return_value=(unit+' loaded active running\n').encode()):
            with self.assertRaisesRegex(RuntimeError,'Close all other'):
                self.runner.no_other_sessions()
        unit=f'castom-firefox4-tun-{self.runner.udp}-abcdefabcdefabcdefabcdef.service'
        with patch.object(q,'capture',return_value=(unit+' loaded active running\n').encode()):
            self.runner.no_other_sessions()

    def test_symlink_report_and_file_rejected(self):
        other=self.root/'outside'
        other.write_bytes(b'data')
        alias=self.root/'link';alias.symlink_to(other)
        with self.assertRaises(OSError):
            q.safe_read(alias)
        with self.assertRaisesRegex(RuntimeError,'symlink'):
            q.private_work(alias)
        self.assertEqual(other.read_bytes(),b'data')

    def test_archive_requires_same_source_and_exact_hash(self):
        entries={'payload/VERSION':(b'6.0\n',0o644),'install.sh':(b'hello',0o755)}
        archive=self.root/'candidate.tar.gz'
        archive.write_bytes(build_release.archive_bytes(entries,'6.0'))
        args=argparse.Namespace(commit='1'*40,sha256=q.digest(archive.read_bytes()),archive=archive)
        with patch.object(q,'git',side_effect=['1'*40,'']), \
             patch.object(build_release,'source_entries',return_value=('1'*40,entries)):
            self.assertEqual(q.verified_entries(args),(entries,'6.0',archive.read_bytes()))
        archive.write_bytes(b'wrong')
        with patch.object(q,'git',side_effect=['1'*40,'']), \
             patch.object(build_release,'source_entries',return_value=('1'*40,entries)):
            with self.assertRaisesRegex(RuntimeError,'checksum'):
                q.verified_entries(args)
        with patch.object(q,'git',return_value='2'*40):
            with self.assertRaisesRegex(RuntimeError,'HEAD differs'):
                q.verified_entries(args)

    def test_extract_exact_archive_member_inventory(self):
        entries={'payload/VERSION':(b'6.0\n',0o644),'install.sh':(b'hello',0o755)}
        data=build_release.archive_bytes(entries,'6.0')
        folder=q.extract(entries,'6.0',data,self.root)
        self.assertEqual((folder/'payload/VERSION').read_bytes(),b'6.0\n')
        self.assertEqual((folder/'install.sh').stat().st_mode&0o777,0o700)
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(RuntimeError,'differs'):
                q.extract({**entries,'install.sh':(b'wrong',0o755)},'6.0',data,temp)

    def test_reboot_requires_changed_boot_id(self):
        self.runner.details['boot_before']=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        with patch.object(self.runner,'cmd') as cmd:
            with self.assertRaisesRegex(q.Pause,'not changed'):
                self.runner.reboot()
            cmd.assert_not_called()

    def test_restore_component_refuses_unrelated_binary(self):
        self.runner.details['component_before']=['a'*64,'b'*64]
        with patch.object(self.runner,'pair',return_value=['c'*64,'d'*64]), \
             patch.object(q,'confirm') as confirm:
            with self.assertRaisesRegex(RuntimeError,'no longer retained'):
                self.runner.restore_component()
            confirm.assert_not_called()
        self.assertIn('component_before',self.runner.details)

    def test_deactivate_reactivates_after_disabled_check_failure(self):
        self.runner.all_closed=Mock()
        self.runner.pair=Mock(return_value=['a'*64,'b'*64])
        self.runner.inventory=Mock(return_value={})
        self.runner.installed_exact=Mock()
        events=[]
        def cmd(action):
            events.append(action)
        self.runner.cmd=cmd
        self.runner.service=Mock(side_effect=RuntimeError('disabled check failed'))
        with self.assertRaisesRegex(RuntimeError,'disabled check failed'):
            self.runner.deactivate()
        self.assertIn('--reactivate',events)

    def test_completed_cleanup_cannot_retry_stages_against_deleted_profiles(self):
        self.runner.steps['cleanup']='passed'
        with patch.object(self.runner,'step') as step:
            self.runner.run()
            step.assert_not_called()


if __name__=='__main__':
    unittest.main(verbosity=2)
