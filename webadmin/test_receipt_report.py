# SPDX-License-Identifier: Apache-2.0
import unittest
from unittest.mock import patch
import sqlite3
import kernel


class ReceiptReport(unittest.TestCase):
    def test_summary(self):
        with sqlite3.connect(':memory:') as db, patch.object(kernel,'facts') as facts:
            db.row_factory=sqlite3.Row
            db.executescript(kernel.SCHEMA)
            facts.return_value.report.side_effect=lambda:dict(issues=[],coverage=[],totals={})
            fields=dict(operation='read',revision='rev1',source='source1',route='primary')
            receipt=dict(fields,durableReceipt='opaque-ref')
            rows=[dict(fields,receipt=receipt),fields,dict(fields,receipt=dict(receipt,revision='rev2')),
                  dict(fields,receipt=dict(receipt,route='alternate')),None]
            result=kernel.report(db,dict(targetEvidence=rows),None)
            self.assertEqual(result['targetEvidence'],dict(unverified=1,unknown=4,invalid_batch=False))
            self.assertNotIn('opaque-ref',repr(result))
            self.assertNotIn('primary',repr(result))

    def test_bounds(self):
        for bad in [None,{},[{}]*1001]:
            self.assertTrue(kernel.receipt_counts(bad)['invalid_batch'])
        self.assertEqual(kernel.receipt_counts([]),dict(unverified=0,unknown=0,invalid_batch=False))

    def test_metadata(self):
        fields=dict(operation='read',revision='rev1',source='source1',route='primary')
        receipt=dict(fields,durableReceipt='opaque-ref')
        row=dict(fields,receipt=receipt)
        other=dict(row,operation='list',receipt=dict(receipt,operation='list'))
        self.assertEqual(kernel.receipt_counts([row,row,other])['unverified'],3)
        self.assertEqual(kernel.receipt_counts([row]*1000)['unverified'],1000)
        self.assertEqual(kernel.receipt_counts([row]*1001),dict(unverified=0,unknown=0,invalid_batch=True))
        for bad in ['unknown','x'*129,1,{},['x'],'eyJ']:
            for name in fields:
                for item in (dict(row,**{name:bad}),dict(row,receipt=dict(receipt,**{name:bad})),dict(row,receipt=dict(receipt,durableReceipt=bad))):
                    self.assertEqual(kernel.receipt_counts([item]),dict(unverified=0,unknown=1,invalid_batch=False))
