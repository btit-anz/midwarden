# SPDX-License-Identifier: Apache-2.0
import sqlite3
import unittest

import kernel as k


class SourceFloorFactsTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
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

    def config(self, floor):
        profile = dict(self.base_settings['sources']['source'], minimumByKind=floor)
        return dict(self.base_settings, sources={'source': profile})

    def test_per_source_empty_and_bounds(self):
        with self.assertRaises(ValueError):
            self.facts(dict(self.base_settings, minimumByKind={'asset': 1}))
        settings = self.config({'asset': 0})
        settings['sources']['other'] = dict(settings['sources']['source'], minimumByKind={'asset': 25000})
        k.snapshot(self.db, 'other', [], self.now, 'other')
        cov = {x['id']: x for x in self.facts(settings).coverage}
        self.assertFalse(cov['source']['partial'])
        self.assertTrue(cov['other']['partial'])
        self.assertEqual(cov['other']['limitNote'], 'This source is incomplete for configured population floors.')

    def facts(self, settings=None):
        return k.facts(self.db, settings or self.base_settings, evaluate=lambda batch: ['supported'] * len(batch))

    def test_default_and_equal_restore(self):
        report = self.facts()
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertFalse(source['partial'])
        self.assertEqual(source['limitNote'], 'This source covers only the configured population.')

        settings = self.config({'asset': 2, 'person': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertFalse(source['partial'])
        self.assertEqual(source['limitNote'], 'This source covers only the configured population.')

    def test_floor_trips_partial_without_clearing(self):
        settings = self.config({'asset': 3, 'person': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertTrue(source['partial'])
        self.assertEqual(source['status'], 'current')
        self.assertEqual(source['limitNote'], 'This source is incomplete for configured population floors.')

    def test_restored_and_unrelated_kinds_cannot_compensate(self):
        settings = self.config({'asset': 2, 'link': 1})
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertTrue(source['partial'])
        self.assertEqual(source['status'], 'current')

        k.snapshot(self.db, 'source', self.rows + [dict(kind='link', id='l1', src='a1', dst='a2', rel='member', at=self.now)], self.now + 1, 'source', self.now + 1)
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertFalse(source['partial'])

    def test_already_partial_remains_partial(self):
        settings = self.config({'asset': 1})
        settings['sources']['source']['partial'] = True
        report = self.facts(settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertTrue(source['partial'])
        self.assertEqual(source['status'], 'current')

    def test_malformed_rejected(self):
        with self.assertRaises(ValueError):
            self.facts(dict(self.base_settings, scim={'minimumByKind': {'person': 1}}))
        self.base_settings['sources']['source']['minByKind']={'asset':1}
        with self.assertRaises(ValueError):
            self.facts()
        del self.base_settings['sources']['source']['minByKind']
        bad = [
            None, [], False, {'grant': 1}, {'asset': 25000, 'link': 1},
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
                self.facts(self.config(floor))

    def test_unrelated_kind_keys_rejected(self):
        for floor in [{'unknown': 1}, {'asset': 1, 'ghost': 2}, {'link': 1, 'x': 0}]:
            with self.assertRaises(ValueError):
                self.facts(self.config(floor))

    def test_existing_stale_state_is_preserved(self):
        stale_settings = self.config({'asset': 3})
        row = self.db.execute('SELECT asof,received,body,fingerprint FROM snapshots WHERE source=?', ('source',)).fetchone()
        self.db.execute('UPDATE snapshots SET asof=? WHERE source=?', (row['asof'] - 1000, 'source'))
        report = self.facts(stale_settings)
        source = next(item for item in report.coverage if item['id'] == 'source')
        self.assertEqual(source['status'], 'stale')
        self.assertTrue(source['partial'])


if __name__ == '__main__':
    unittest.main()



class TraverseCompatibilityTests(unittest.TestCase):
    def test_report_accepts_single_value_traverse_results(self):
        import sqlite3
        from unittest.mock import patch
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript(k.SCHEMA)
        now = k.clock()
        settings = dict(policy=dict(), sources=dict(source=dict(ttl=600, kinds=['asset'], scope='source', partial=False, gate=True)))
        facts = [dict(kind='asset', id='asset-a', type='service', mode='managed', state='active', at=now)]
        k.snapshot(db, 'source', facts, now, 'source', now)
        engine = k.facts(db, settings, evaluate=lambda batch: ['supported'] * len(batch))
        with patch.object(engine, 'traverse', return_value=['asset-a']):
            report = engine.report()
        self.assertIn('assets', report)
        self.assertEqual(report['totals']['assets'], 1)
