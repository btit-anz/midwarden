# SPDX-License-Identifier: Apache-2.0
import unittest
from owner_inventory import PLACEHOLDERS

from evidence_contract import (
    VERSION,
    encode,
    validate_batch,
    validate_fixture,
    validate_record,
    reject_cross_tenant,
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

    def assertInvalid(self, value_or_batch, *, tenant=None):
        with self.assertRaises(ValueError) as ctx:
            if tenant is None and isinstance(value_or_batch, list):
                validate_batch(value_or_batch)
            elif tenant is None and isinstance(value_or_batch, dict):
                validate_record(value_or_batch)
            elif tenant is None:
                validate_batch(value_or_batch)
            else:
                validate_fixture(value_or_batch, tenant=tenant)
        self.assertEqual(str(ctx.exception), 'invalid evidence')

    def test_validate_record(self):
        self.assertEqual(validate_record(self.record), self.record)

    def test_missing_version_and_required_fields(self):
        self.assertInvalid(dict(self.record, version=None))
        for key in ('tenant', 'issuer', 'subject', 'identity', 'grant', 'route', 'operation', 'revision', 'receipt_id', 'purpose'):
            with self.subTest(key=key):
                data = dict(self.record)
                del data[key]
                self.assertInvalid(data)

    def test_non_dict_and_wrong_scalar_types(self):
        for value in (None, 0, 1, True, [], [self.record]):
            with self.subTest(value=type(value).__name__):
                with self.assertRaisesRegex(ValueError, '^invalid evidence$'):
                    validate_record(value)
                if value != [self.record]:
                    self.assertInvalid(value)
                for key in self.record:
                    self.assertInvalid(dict(self.record, **{key:value}))
        self.assertEqual(validate_batch([self.record]), [self.record])

    def test_empty_batch_and_empty_strings(self):
        self.assertInvalid([])
        for key in ('tenant', 'issuer', 'subject', 'identity', 'grant', 'route', 'operation', 'revision', 'receipt_id', 'purpose'):
            with self.subTest(key=key):
                self.assertInvalid(dict(self.record, **{key: ''}))

    def test_lengths_and_whitespace_and_controls(self):
        for value in ('a' * 128, 'a' * 129, ' tenant-a', 'tenant-a ', 'tenant\n-a'):
            with self.subTest(value=repr(value)):
                self.assertInvalid(dict(self.record, tenant=value))

    def test_credential_shapes_and_placeholders(self):
        shapes = (
            'eyJabc', 'ghp_abc', 'github_pat_abc', 'sk-abc', 'AKIA' + '1' * 16, 'token:abc',
            'a..b', 'abc def', 'Аbc', 'sha256:bad', *PLACEHOLDERS,
        )
        for value in shapes:
            self.assertInvalid([dict(self.record, tenant=value)], tenant=value)
        for field in ('tenant', 'issuer', 'subject', 'identity', 'grant', 'route', 'operation', 'revision', 'receipt_id', 'purpose'):
            for value in shapes:
                with self.subTest(field=field, value=value):
                    self.assertInvalid(dict(self.record, **{field: value}))
                    self.assertInvalid(dict(self.record, **{field: value.upper()}))
                    self.assertInvalid(dict(self.record, **{field: value.title()}))

    def test_mixed_tenant_and_tenant_argument(self):
        batch = [self.record, dict(self.record, receipt_id='rcpt-2', tenant='tenant-b')]
        self.assertInvalid(batch, tenant='tenant-a')
        self.assertInvalid([self.record], tenant='tenant-b')
        self.assertInvalid([self.record], tenant='unknown')
        self.assertInvalid([self.record], tenant=' tenant-a')
        self.assertInvalid([self.record], tenant='')

    def test_non_mutation(self):
        record = dict(self.record)
        batch = [record]
        snapshot = dict(record)
        batch_snapshot = list(batch)
        self.assertEqual(validate_record(record), snapshot)
        self.assertEqual(record, snapshot)
        self.assertEqual(batch, batch_snapshot)

    def test_validate_batch_and_duplicates(self):
        batch = [self.record, dict(self.record, receipt_id='rcpt-2')]
        self.assertEqual(validate_batch(batch), batch)
        self.assertInvalid([self.record, dict(self.record)])

    def test_cross_tenant_rejection(self):
        self.assertInvalid([self.record], tenant='tenant-b')
        with self.assertRaises(ValueError) as ctx:
            reject_cross_tenant([self.record], tenant='tenant-b')
        self.assertEqual(str(ctx.exception), 'invalid evidence')

    def test_encode(self):
        encoded = encode([self.record], tenant='tenant-a')
        self.assertEqual(encoded, '[{"grant":"grant-a","identity":"identity-a","issuer":"issuer-a","operation":"withdraw","purpose":"evidence-review","receipt_id":"rcpt-1","revision":"rev-1","route":"route-a","subject":"subject-a","tenant":"tenant-a","version":"evidence-contract-v1"}]')
        with self.assertRaises(ValueError) as ctx:
            encode([self.record, dict(self.record, receipt_id='rcpt-2', tenant='tenant-b')], tenant='tenant-a')
        self.assertEqual(str(ctx.exception), 'invalid evidence')
        with self.assertRaises(TypeError):
            encode([self.record])
        self.assertInvalid([self.record],tenant='wrong')
        with self.assertRaisesRegex(ValueError,'^invalid evidence$'):
            encode([self.record],tenant='wrong')

    def test_positive_boundaries(self):
        for value in ('a-' * 63 + 'ab','sha256:'+'b'*64,'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'):
            row=dict(self.record,tenant=value)
            self.assertEqual(validate_fixture([row],tenant=value),[row])
        missing = dict(self.record)
        del missing['version']
        self.assertInvalid(missing)
        for wrong in ({},(),None,False,42):
            with self.assertRaisesRegex(ValueError,'^invalid evidence$'):
                validate_batch(wrong)
        for wrong in ([],{},None,False,42):
            with self.assertRaisesRegex(ValueError,'^invalid evidence$'):
                validate_fixture([self.record],tenant=wrong)

    def test_key_order_independence(self):
        reordered = dict((k, self.record[k]) for k in reversed(list(self.record.keys())))
        self.assertEqual(encode([reordered], tenant='tenant-a'), encode([self.record], tenant='tenant-a'))


if __name__ == '__main__':
    unittest.main()
