# SPDX-License-Identifier: Apache-2.0
import sqlite3
import unittest

import kernel as k
import descriptive_module as dm


class ReceiptReportTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(k.SCHEMA)
        self.now = k.clock()
        self.settings = dict(
            policy=dict(),
            sources=dict(source=dict(ttl=600, kinds=['asset'], scope='source', partial=False, gate=True)),
        )
        facts = [dict(kind='asset', id='asset-a', type='service', mode='managed', state='active', at=self.now)]
        k.snapshot(self.db, 'source', facts, self.now, 'source', self.now)

    def test_report_counts_matched_receipts(self):
        with self.db as c:
            c.execute('INSERT INTO tasks VALUES(?,?,?,?,?,?,?)', ('job-1', 'grant-1', 'run-1', 'req-1', 'reserved', self.now, None))
            c.execute('INSERT INTO tickets VALUES(?,?,?,?,?)', ('job-1', 'open', '', 0, 'ref-1'))
        report = k.report(self.db, self.settings, evaluate=lambda batch: ['supported'] * len(batch))
        self.assertEqual(report['totals']['matched_receipts'], 1)
        self.assertEqual(report['issues'][0]['case']['reference'], 'ref-1')

    def test_descriptive_helper_matches_minimally(self):
        ok = dm.describe_operation_target_evidence('op', 'rev', 'src', 'route',
                                                   {'operation': 'op', 'revision': 'rev', 'source': 'src', 'route': 'route', 'durableReceipt': 'r-1'})
        self.assertEqual(ok['outcome'], 'matched')
        self.assertEqual(ok['receipt'], 'matched')
        self.assertFalse(ok['verified'])

    def test_descriptive_helper_distinguishes_missing_and_mismatched(self):
        missing = dm.describe_operation_target_evidence('op', 'rev', 'src', 'route', None)
        mismatched = dm.describe_operation_target_evidence('op', 'rev', 'src', 'route',
                                                           {'operation': 'op', 'revision': 'rev', 'source': 'src', 'route': 'other', 'durableReceipt': 'r-1'})
        self.assertEqual(missing['outcome'], 'missing')
        self.assertEqual(missing['receipt'], 'missing')
        self.assertEqual(mismatched['outcome'], 'mismatched')
        self.assertEqual(mismatched['receipt'], 'missing')

    def test_report_stays_bounded(self):
        with self.db as c:
            c.execute('INSERT INTO tasks VALUES(?,?,?,?,?,?,?)', ('job-2', 'grant-2', 'run-2', 'req-2', 'reserved', self.now, None))
        report = k.report(self.db, self.settings, evaluate=lambda batch: ['supported'] * len(batch))
        self.assertIn('matched_receipts', report['totals'])
        self.assertIsInstance(report['totals']['matched_receipts'], int)
        self.assertLessEqual(report['totals']['matched_receipts'], report['totals']['issues'])


if __name__ == '__main__':
    unittest.main()