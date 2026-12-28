# SPDX-License-Identifier: Apache-2.0
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

import kernel as k


class SourceFloorFactsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.db.executescript(k.SCHEMA)
        self.now = k.clock()
        self.base_settings = dict(
            policy=dict(),
            sources=dict(
                source=dict(ttl=600, kinds=['asset', 'person', 'link'], scope='source', partial=False, gate=True)
            ),
        )
        self.rows = [
            dict(kind='asset', id='a1', type='service', mode='managed', state='active', at=self.now),
            dict(kind='asset', id='a2', type='service', mode='managed', state='active', at=self.now),
            dict(kind='person', id='p1', state='active', at=self.now),
        ]
        k.snapshot(self.db, 'source', self.rows, self.now, 'source', self.now)

    def facts(self, settings=None):
        return k.facts(self.db, settings or self.base_settings, evaluate=lambda batch: ['supported'] * len(batch))

    def test_default_and_equal_restore(self):
        report = self.facts()
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertFalse(source['partial'])
        self.assertEqual(source['limitNote'], 'This source covers only the configured population.')

        settings = dict(self.base_settings, minimumByKind={'asset': 2, 'person': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertFalse(source['partial'])
        self.assertEqual(source['limitNote'], 'This source covers only the configured population.')

    def test_floor_trips_partial_without_clearing(self):
        settings = dict(self.base_settings, minimumByKind={'asset': 3, 'person': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertTrue(source['partial'])
        self.assertEqual(source['status'], 'current')
        self.assertEqual(source['limitNote'], 'This source is incomplete for configured population floors.')

    def test_restored_and_unrelated_kinds_cannot_compensate(self):
        settings = dict(self.base_settings, minimumByKind={'asset': 2, 'link': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertTrue(source['partial'])
        self.assertEqual(source['status'], 'current')

        k.snapshot(self.db, 'source', self.rows + [dict(kind='link', id='l1', src='a1', dst='a2', rel='member', at=self.now)], self.now + 1, 'source', self.now + 1)
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertFalse(source['partial'])

    def test_already_partial_remains_partial(self):
        settings = dict(self.base_settings, minimumByKind={'asset': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertTrue(source['partial'])
        self.assertEqual(source['status'], 'current')

    def test_malformed_rejected(self):
        bad = [
            {'asset': 1},
            {'asset': -1},
            {'asset': 25001},
            {'asset': True},
            {'asset': '1'},
            {'asset': None},
            {'asset': 1.5},
            {'asset': [1]},
        ]
        for floor in bad:
            with self.assertRaises(ValueError):
                self.facts(dict(self.base_settings, minimumByKind=floor))

    def test_unrelated_kind_keys_rejected(self):
        for floor in [{'unknown': 1}, {'asset': 1, 'ghost': 2}, {'link': 1, 'x': 0}]:
            with self.assertRaises(ValueError):
                self.facts(dict(self.base_settings, minimumByKind=floor))

    def test_existing_stale_state_is_preserved(self):
        stale_settings = dict(self.base_settings, minimumByKind={'asset': 3})
        row = self.db.execute('SELECT asof,received,body,fingerprint FROM snapshots WHERE source=?', ('source',)).fetchone()
        self.db.execute('UPDATE snapshots SET asof=? WHERE source=?', (row['asof'] - 1000, 'source'))
        report = self.facts(stale_settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertEqual(source['status'], 'stale')
        self.assertTrue(source['partial'])


if __name__ == '__main__':
    unittest.main()