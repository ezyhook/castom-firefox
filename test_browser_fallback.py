"""Source-only checks for the temporary, namespace-pinned UDP/443 fault."""
import errno
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from experiments.udp import check_fallback as f

TARGET = ('castom-firefox4-udp-test', 'net:[101]', 62001, 62002)
CONTROL = ('castom-firefox4-release-test', 'net:[102]', 62003, 62004)
BASE = [{'priority': 0, 'src': 'all', 'table': 'local'},
        {'priority': 1, 'src': 'all', 'dst': '169.254.0.0', 'dstlen': 16,
         'action': 'prohibit', 'ipproto': 'udp'},
        {'priority': 32766, 'src': 'all', 'table': 'main'},
        {'priority': 32767, 'src': 'all', 'table': 'default'}]
BLOCK = {'priority': 2, 'src': 'all', 'action': 'prohibit',
         'ipproto': 'udp', 'dport': 443}
ADDED = BASE[:2] + [BLOCK] + BASE[2:]


class BrowserFallback(unittest.TestCase):
    def test_namespace_pin_and_exact_selector(self):
        with patch.object(f.os, 'readlink', return_value='net:[1]'), \
             patch.object(f.subprocess, 'run', return_value=SimpleNamespace(stdout=b'')) as run:
            f.change_rule(TARGET, 'add')
            command = run.call_args.args[0]
            self.assertEqual(command[:7], ['/usr/bin/sudo', '-n', '/usr/bin/ip', 'netns',
                                           'exec', TARGET[0], '/usr/bin/sh'])
            self.assertIn(f.PIN, command)
            self.assertIn(TARGET[1], command)
            self.assertEqual(command[-9:], ['rule', 'add', *f.RULE])
            f.change_rule(TARGET, 'del')
            self.assertEqual(run.call_args.args[0][-9:], ['rule', 'del', *f.RULE])
            for bad in (('host', *TARGET[1:]), (TARGET[0], 'net:[1]', *TARGET[2:])):
                with self.assertRaises(RuntimeError):
                    f.change_rule(bad, 'add')
            self.assertEqual(run.call_count, 2)

    def test_exact_rule_delta_and_free_priority(self):
        f.require_baseline(BASE)
        f.require_added(BASE, ADDED)
        f.require_added(BASE, BASE[:2] + [dict(BLOCK, dport_mask='0xffff')] + BASE[2:])
        with self.assertRaises(RuntimeError):
            f.require_baseline(ADDED)
        for bad in (BASE, ADDED[:-1], BASE[:2] + [dict(BLOCK, dport=53)] + BASE[2:],
                    BASE[:2] + [dict(BLOCK, action='blackhole')] + BASE[2:]):
            with self.assertRaises(RuntimeError):
                f.require_added(BASE, bad)

    def test_probe_requires_explicit_denial_not_timeout(self):
        with patch.object(f.live, 'run_in_namespace', return_value={'443': errno.EACCES, '3478': 0}):
            f.verify_probe(TARGET, True)
        with patch.object(f.live, 'run_in_namespace', return_value={'443': errno.ETIMEDOUT, '3478': 0}):
            with self.assertRaises(RuntimeError):
                f.verify_probe(TARGET, True)
        with patch.object(f.live, 'run_in_namespace', return_value={'443': 0, '3478': 0}):
            f.verify_probe(TARGET, False)

    def test_restore_exact_rule_and_preserve_unrelated_changes(self):
        with patch.object(f, 'rules', side_effect=[ADDED, BASE]), \
             patch.object(f, 'change_rule') as change:
            f.restore_rule(TARGET, BASE)
            change.assert_called_once_with(TARGET, 'del')
        with patch.object(f, 'rules', return_value=BASE), patch.object(f, 'change_rule') as change:
            f.restore_rule(TARGET, BASE)
            change.assert_not_called()
        other = BASE + [{'priority': 40000, 'table': 'main'}]
        with patch.object(f, 'rules', return_value=other), patch.object(f, 'change_rule') as change:
            with self.assertRaisesRegex(RuntimeError, 'not restored'):
                f.restore_rule(TARGET, BASE)
            change.assert_not_called()

    def exercise(self, outcome, error=None):
        state = []
        def change(session, operation):
            self.assertEqual(session, TARGET)
            state.append(operation)
            if operation == 'add' and error:
                raise error
        def read_rules(session):
            self.assertEqual(session, TARGET)
            return ADDED if state and state[-1] == 'add' else BASE
        with patch.object(f.sys.stdin, 'isatty', return_value=True), \
             patch.object(f.os, 'getuid', return_value=1000), patch.object(f.os, 'geteuid', return_value=1000), \
             patch.object(f, 'profile_config'), patch.object(f.live, 'check', return_value=[TARGET, CONTROL]), \
             patch.object(f, 'rules', side_effect=read_rules), patch.object(f, 'change_rule', side_effect=change), \
             patch.object(f, 'verify_probe'), patch.object(f, 'observe_browser', return_value=outcome) as observe:
            if error is not None:
                with self.assertRaises(type(error)):
                    f.check(Path('/fixture'), 'udp-test', 'release-test')
                observe.assert_not_called()
            elif outcome == 'h2-match':
                f.check(Path('/fixture'), 'udp-test', 'release-test')
            elif outcome == 'h2-mismatch':
                with self.assertRaisesRegex(RuntimeError, 'did not match'):
                    f.check(Path('/fixture'), 'udp-test', 'release-test')
            else:
                with self.assertRaisesRegex(SystemExit, 'INCONCLUSIVE'):
                    f.check(Path('/fixture'), 'udp-test', 'release-test')
        self.assertEqual(state, ['add', 'del'])

    def test_h2_success_mismatch_or_timeout_all_restore_rule(self):
        for outcome in ('h2-match', 'h2-mismatch', 'h3', 'no-response', 'timeout'):
            with self.subTest(outcome=outcome):
                self.exercise(outcome)

    def test_even_uncertain_add_timeout_or_interrupt_restores_rule(self):
        for error in (subprocess.TimeoutExpired('ip', 8), KeyboardInterrupt()):
            with self.subTest(error=type(error)):
                self.exercise('other', error)

    def test_reject_incorrect_target_config_before_network_changes(self):
        with patch.object(f.live, 'read_json', return_value={'config':
                {'network_mode': 'tun', 'udp_mode': 'uot-v2', 'http3': True, 'ip_mode': 'dual'}}), \
             patch.object(f.subprocess, 'run') as command:
            with self.assertRaisesRegex(RuntimeError, 'IPv4-only'):
                f.profile_config(Path('/fixture'), 'udp-test', True)
            command.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
