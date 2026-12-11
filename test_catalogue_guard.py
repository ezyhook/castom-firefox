"""Exercise live catalogue guards without accessing real credentials or data."""
import contextlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent/'payload/app/core'))
import proxies
import dns_catalog
import update_guard


class CatalogueGuard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.runtime = self.root/'runtime'
        self.runtime.mkdir(mode=0o700)
        for module, name in ((proxies, 'proxies'), (dns_catalog, 'dns')):
            mock = patch.object(module, 'ROOT', self.root/name)
            mock.start()
            self.addCleanup(mock.stop)
        mock = patch.object(update_guard, 'runtime_directory', return_value=self.runtime)
        mock.start()
        self.addCleanup(mock.stop)
        mock = patch('project_paths.layout_version', return_value=proxies.PATHS.version)
        mock.start()
        self.addCleanup(mock.stop)
        self.proxy = proxies.Catalogue(proxies.ROOT)
        self.dns = dns_catalog.Catalogue(dns_catalog.ROOT)
        self.fields = dict(name='Example', kind='SOCKS5', host='127.0.0.1',
                           port=1096, auth=False)

    def test_exclusive_blocks_all_live_mutations(self):
        calls = (lambda: self.proxy.save(None, self.fields),
                 lambda: self.proxy.delete('a'*32),
                 self.proxy.seed,
                 lambda: self.dns.save(None, 'Example', dns_catalog.PRESETS['Quad9']),
                 lambda: self.dns.delete('Example'))
        with update_guard.guard(exclusive=True):
            for call in calls:
                with self.assertRaisesRegex(ValueError, 'active'):
                    call()
        self.assertFalse(self.proxy.root.exists())
        self.assertFalse(self.dns.root.exists())

    def test_live_mutations_work_with_shared_guard(self):
        with update_guard.guard():
            ident, _ = self.proxy.save(None, self.fields)
            self.proxy.delete(ident)
            self.dns.save(None, 'Example', dns_catalog.PRESETS['Quad9'])
            self.dns.delete('Example')
        self.assertEqual(self.proxy.read(), {})
        self.assertEqual(self.dns.read(), {})

    def test_stale_layout_refused(self):
        with patch('project_paths.layout_version', return_value=3):
            with self.assertRaisesRegex(ValueError, 'Data layout changed'):
                self.proxy.seed()
            with self.assertRaisesRegex(ValueError, 'Data layout changed'):
                self.dns.save(None, 'Example', dns_catalog.PRESETS['Quad9'])

    def test_offline_snapshot_roots(self):
        proxy = proxies.Catalogue(self.root/'snapshot-proxies')
        dns = dns_catalog.Catalogue(self.root/'snapshot-dns')
        with update_guard.guard(exclusive=True):
            proxy.seed()
            dns.save(None, 'Example', dns_catalog.PRESETS['Quad9'])
        self.assertEqual(len(proxy.read()), 3)
        self.assertIn('Example', dns.read())

    def test_live_alias_cannot_skip_guard(self):
        self.proxy.root.mkdir(mode=0o700)
        alias = self.root/'alias'
        alias.symlink_to(self.proxy.root, target_is_directory=True)
        with update_guard.guard(exclusive=True):
            with self.assertRaisesRegex(ValueError, 'active'):
                proxies.Catalogue(alias).seed()


if __name__ == '__main__':
    unittest.main(verbosity=2)
