# SPDX-License-Identifier: Apache-2.0
import unittest

from evidence_contract import (
    VERSION,
    validate_record,
    verify_receipt,
    validate_batch,
    validate_fixture,
    reject_cross_tenant,
    encode,
)


class EvidenceContractTests(unittest.TestCase):
    def setUp(self):
        self.record = dict(
            version=VERSION,
            tenant='tenant-a',
            issuer='issuer-a',
            subject='subject-a',
            identity='identity-a',
            grant='grant-a',
            route='route-a',
            operation='withdraw',
            revision='rev-1',
            receipt_id='rcpt-1',
            purpose='evidence-review',
        )

    def test_validate_record(self):
        self.assertEqual(validate_record(self.record), self.record)

    def test_validate_batch_and_duplicates(self):
        batch = [self.record, dict(self.record, receipt_id='rcpt-2')]
        self.assertEqual(validate_batch(batch), batch)
        with self.assertRaises(ValueError):
            validate_batch([self.record, dict(self.record)])

    def test_cross_tenant_rejection(self):
        with self.assertRaises(ValueError):
            validate_fixture([self.record], tenant='tenant-b')
        with self.assertRaises(ValueError):
            reject_cross_tenant([self.record], tenant='tenant-b')

    def test_strict_types_and_fields(self):
        for key in ('tenant', 'issuer', 'subject', 'identity', 'grant', 'route', 'operation', 'revision', 'receipt_id', 'purpose'):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    validate_record(dict(self.record, **{key: None}))
        with self.assertRaises(ValueError):
            validate_record(dict(self.record, extra='nope'))
        with self.assertRaises(ValueError):
            validate_record(dict(self.record, version='bad'))

    def test_bounded_batch(self):
        batch = [dict(self.record, receipt_id=f'rcpt-{i}') for i in range(128)]
        self.assertEqual(len(validate_batch(batch)), 128)
        with self.assertRaises(ValueError):
            validate_batch(batch + [dict(self.record, receipt_id='rcpt-129')])

    def test_trusted_binding(self):
        expected = dict(self.record)
        for field in ('tenant', 'issuer', 'identity', 'subject', 'grant', 'route',
                      'revision', 'operation', 'purpose', 'receipt_id'):
            with self.subTest(field=field):
                seen = set()
                other = dict(self.record, **{field: 'other-ref'})
                self.assertEqual(validate_record(other), other)
                with self.assertRaisesRegex(ValueError, '^invalid evidence$'):
                    verify_receipt(other, expected=expected, seen=seen)
                self.assertEqual(seen, set())
                self.assertEqual(verify_receipt(self.record, expected=expected, seen=seen), expected)
                self.assertEqual(seen, {'rcpt-1'})
        self.assertEqual(expected, self.record)

    def test_replay_and_invalid_context(self):
        expected = dict(self.record)
        consumed = set()
        verify_receipt(self.record, expected=expected, seen=consumed)
        for item in (self.record, dict(self.record, tenant='tenant-b')):
            with self.assertRaisesRegex(ValueError, '^invalid evidence$'):
                verify_receipt(dict(item), expected=dict(item), seen=consumed)
        self.assertEqual(consumed, {'rcpt-1'})
        for bad in (None, ['rcpt-1'], {}, frozenset()):
            with self.assertRaisesRegex(ValueError, '^invalid evidence$'):
                verify_receipt(self.record, expected=expected, seen=bad)
        for bad in (None, {}, dict(expected, grant='unknown')):
            with self.assertRaisesRegex(ValueError, '^invalid evidence$'):
                verify_receipt(self.record, expected=bad, seen=consumed)
        second = dict(self.record, receipt_id='rcpt-2')
        self.assertEqual(verify_receipt(second, expected=dict(second), seen=consumed), second)
        self.assertEqual(consumed, {'rcpt-1', 'rcpt-2'})

    def test_encode(self):
        encoded = encode([self.record], tenant='tenant-a')
        self.assertIn('tenant-a', encoded)
        self.assertIn('rcpt-1', encoded)


if __name__ == '__main__':
    unittest.main()
