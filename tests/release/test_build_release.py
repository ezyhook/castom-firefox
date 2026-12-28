"""Artifact determinism, source selection and acceptance boundaries."""
import hashlib
import unittest

import build_release as release


class ReleaseArtifact(unittest.TestCase):
    def test_archive_is_deterministic_for_identical_files(self):
        a = {'payload/VERSION': (b'6.0-rc4\n', 0o644), 'install.sh': (b'#!/bin/sh\n', 0o755)}
        b = dict(reversed(list(a.items())))
        first = release.archive_bytes(a, '6.0-rc4')
        self.assertEqual(first, release.archive_bytes(b, '6.0-rc4'))
        b['install.sh'] = (b'#!/bin/sh\nexit 1\n', 0o755)
        self.assertNotEqual(hashlib.sha256(first).digest(), hashlib.sha256(release.archive_bytes(b, '6.0-rc4')).digest())

    def test_runtime_helpers_included_and_development_or_live_data_excluded(self):
        for name in ('application_update.py', 'release_lifecycle.py', 'runtime_stage.py',
                     'repair_noexec.py', 'original/VERSION', 'runtime-controller/daemon.py'):
            self.assertTrue(release.included(name), name)
        for name in ('experiments/udp/check_managed.py', 'experiments/tun/live_probe.py',
                     'fixtures/rc2-payload.tar.xz', 'tests/fixtures/rc2-payload.tar.xz',
                     'tests/legacy/compat/core/system/daemon.py',
                     'tests/installer/test_fresh_profiles.py', 'tests/__init__.py',
                     'tests/README.md', 'test_fresh_profiles.py', 'test_current.py',
                     'test_universal.py', 'test_installer.py',
                     'audit/report.md', 'gen_manifest.py', 'run_tests.py', 'build_release.py',
                     'data/profiles/demo/config.json', 'release-acceptance.json', 'github-transcript.json',
                     'payload/data/profiles/demo/config.json', 'payload/app/ui/__pycache__/manager.pyc',
                     '../payload/VERSION', '/payload/VERSION'):
            self.assertFalse(release.included(name), name)

    def acceptance(self):
        return {'schema': 1, 'artifact_sha256': 'a'*64, 'version': '6.0', 'tested_commit': 'b'*40,
                'supported_platforms': ['ubuntu-gnome'],
                'systems': {name: {'tester': 'maintainer', 'tested_at': '2026-12-12T12:00:00Z',
                                   'environment': 'documented test VM', 'evidence': 'acceptance log',
                                   'scenarios': {item: 'passed' for item in release.SCENARIOS}}
                            for name in release.PLATFORMS}}

    def test_stable_acceptance_requires_exact_artifact_and_all_scenarios(self):
        record = self.acceptance()
        release.validate_acceptance(record, 'a'*64, '6.0')
        with self.assertRaisesRegex(ValueError, 'exact release artifact'):
            release.validate_acceptance(record, 'c'*64, '6.0')
        record['systems']['arch-hyprland']['scenarios']['fail-closed'] = 'not-run'
        release.validate_acceptance(record, 'a'*64, '6.0')
        record['supported_platforms'].append('arch-hyprland')
        with self.assertRaisesRegex(ValueError, 'Unverified desktop acceptance'):
            release.validate_acceptance(record, 'a'*64, '6.0')

    def test_patch_release_does_not_drop_librewolf_acceptance(self):
        self.assertEqual(release.acceptance_scenarios('6.1.1'),
                         release.SCENARIOS + release.LIBREWOLF_SCENARIOS)
        self.assertEqual(release.acceptance_scenarios('6.0'),release.SCENARIOS)
        record=self.acceptance()
        record['version']='6.1.1'
        with self.assertRaisesRegex(ValueError,'Unverified desktop acceptance'):
            release.validate_acceptance(record,'a'*64,'6.1.1')

    def test_61_stable_gate_also_requires_librewolf_evidence(self):
        record = self.acceptance()
        record['version'] = '6.1'
        scenarios = record['systems']['ubuntu-gnome']['scenarios']
        with self.assertRaisesRegex(ValueError,'Unverified desktop acceptance'):
            release.validate_acceptance(record,'a'*64,'6.1')
        scenarios.update({name:'passed' for name in release.LIBREWOLF_SCENARIOS})
        release.validate_acceptance(record,'a'*64,'6.1')
        scenarios['librewolf-component-update']='not-run'
        with self.assertRaisesRegex(ValueError,'Unverified desktop acceptance'):
            release.validate_acceptance(record,'a'*64,'6.1')

    def test_new_network_and_audio_gates_cannot_be_omitted_or_unverified(self):
        new_gates = ('audio-permissions', 'network-defaults', 'managed-tun',
                     'uot-v2-isolation', 'udp-destination-policy',
                     'http3-fallback-recovery', 'uot-component-update')
        for gate in new_gates:
            with self.subTest(gate=gate):
                record = self.acceptance()
                scenarios = record['systems']['ubuntu-gnome']['scenarios']
                del scenarios[gate]
                with self.assertRaisesRegex(ValueError, 'Unverified desktop acceptance'):
                    release.validate_acceptance(record, 'a'*64, '6.0')
                scenarios[gate] = 'not-run'
                with self.assertRaisesRegex(ValueError, 'Unverified desktop acceptance'):
                    release.validate_acceptance(record, 'a'*64, '6.0')
                scenarios[gate] = 'passed'
                release.validate_acceptance(record, 'a'*64, '6.0')


if __name__ == '__main__':
    unittest.main(verbosity=2)
