"""Unit tests for durable migration intents; no live deployment changes."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import migration_transaction as tx


class Journal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name).resolve()/'data'
        for folder in (self.data, self.data/'state', self.data/'state/install'):
            folder.mkdir(mode=0o700)
        self.path = self.data/'state/install'/tx.NAME

    def test_roundtrip(self):
        initial = tx.begin(self.data)
        self.assertEqual(tx.read(self.data), initial)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        for step in tx.STEPS:
            tx.intent(self.data, step)
            self.assertEqual(tx.read(self.data)['pending'], step)
            tx.observed(self.data, step)
        self.assertEqual(tx.read(self.data)['completed'], list(tx.STEPS))
        with self.assertRaises(ValueError):
            tx.intent(self.data, tx.STEPS[-1])

    def test_existing_record_not_replaced(self):
        first = tx.begin(self.data)
        with self.assertRaises(FileExistsError):
            tx.begin(self.data)
        self.assertEqual(tx.read(self.data), first)

    def test_interrupted_step_not_repeated_blindly(self):
        tx.begin(self.data)
        tx.intent(self.data, tx.STEPS[0])
        with self.assertRaises(ValueError):
            tx.intent(self.data, tx.STEPS[0])
        with self.assertRaises(ValueError):
            tx.observed(self.data, tx.STEPS[1])
        self.assertEqual(tx.read(self.data)['pending'], tx.STEPS[0])

    def test_replace_failure_preserves_record(self):
        first = tx.begin(self.data)
        with patch.object(tx.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                tx.intent(self.data, tx.STEPS[0])
        self.assertEqual(tx.read(self.data), first)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_symlink_refused(self):
        other = self.data/'other'
        other.write_text('preserve')
        self.path.symlink_to(other)
        with self.assertRaises(OSError):
            tx.read(self.data)
        with self.assertRaises(FileExistsError):
            tx.begin(self.data)
        self.assertEqual(other.read_text(), 'preserve')

    def test_hardlink_refused(self):
        tx.begin(self.data)
        os.link(self.path, self.data/'alias')
        with self.assertRaises(ValueError):
            tx.read(self.data)

    def test_public_mode_refused(self):
        tx.begin(self.data)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            tx.read(self.data)

    def test_malformed_and_oversized_refused(self):
        tx.begin(self.data)
        for raw in (b'{}', b' ' * (tx.LIMIT + 1)):
            self.path.write_bytes(raw)
            with self.assertRaises(ValueError):
                tx.read(self.data)

    def test_invalid_order_refused(self):
        record = tx.begin(self.data)
        record['completed'] = [tx.STEPS[1]]
        with self.assertRaises(ValueError):
            tx.validate(record)


if __name__ == '__main__':
    unittest.main(verbosity=2)
