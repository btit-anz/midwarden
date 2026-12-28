# SPDX-License-Identifier: Apache-2.0
import unittest

from descriptive_module import describe_operation_target_evidence


class DescriptiveModuleTests(unittest.TestCase):
    def test_joins_unverified_fields(self):
        result = describe_operation_target_evidence(
            'deploy', 'r1', 'source-a', 'route-x',
            {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'route-x', 'durableReceipt': 'rcpt-9'}
        )
        self.assertEqual(result, dict(
            operation='deploy', revision='r1', source='source-a', route='route-x', receipt='rcpt-9', verified=False, status='unverified'))

    def test_missing_or_mismatched_receipt_is_unknown(self):
        for receipt in (None, {}, {'operation': 'deploy'}, {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'other', 'durableReceipt': 'rcpt-9'}, {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'route-x'}):
            result = describe_operation_target_evidence('deploy', 'r1', 'source-a', 'route-x', receipt)
            self.assertEqual(result['receipt'], 'unknown')

    def test_rejects_empty_join_fields(self):
        for args in [('', 'r1', 'source-a', 'route-x'), ('deploy', '', 'source-a', 'route-x'), ('deploy', 'r1', '', 'route-x'), ('deploy', 'r1', 'source-a', '')]:
            with self.assertRaises(ValueError):
                describe_operation_target_evidence(*args)

    def test_does_not_infer_from_response_like_payload(self):
        payload = {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'route-x', 'durableReceipt': 'rcpt-9', 'response': {'status': 'ok'}}
        result = describe_operation_target_evidence('deploy', 'r1', 'source-a', 'route-x', payload)
        self.assertEqual(result['receipt'], 'rcpt-9')
        self.assertNotIn('response', result)



class ReceiptBoundaryTests(unittest.TestCase):
    fields = dict(operation='deploy', revision='r1', source='source-a', route='route-x')
    invalid = ['x'*129, 'a\nb', 'a b', 'eyJabc', 'BearerX', 'ghp_test',
               'sk-test', 'xoxb-test', '', 12, None, True, [], {}]

    def test_join_boundaries(self):
        for key in self.fields:
            for value in self.invalid:
                with self.subTest(field=key, value=value):
                    with self.assertRaises(ValueError) as error:
                        describe_operation_target_evidence(**dict(self.fields, **{key:value}))
                    self.assertEqual(str(error.exception), 'invalid identifier')

    def check_unknown(self, receipt):
        result = describe_operation_target_evidence(**self.fields, receipt=receipt)
        self.assertEqual(result, dict(self.fields, receipt='unknown', verified=False, status='unknown'))

    def test_independent_mismatches(self):
        for key in self.fields:
            for value in ['other', 7, None]:
                self.check_unknown(dict(self.fields, durableReceipt='rcpt-9', **{key:value}))

    def test_invalid_receipts(self):
        for value in self.invalid + ['unknown']:
            self.check_unknown(dict(self.fields, durableReceipt=value))
            self.check_unknown(value)





class ReservedReferences(unittest.TestCase):
    fields = dict(operation='deploy', revision='r1', source='source-a', route='route-x')

    def test_reserved(self):
        from owner_inventory import PLACEHOLDERS
        variants = [v for key in PLACEHOLDERS for v in (key, key.upper(), key.title())]
        for sample in variants + ['unknown', 'Unknown', 'UNKNOWN', 'github_pat_demo', 'gho_demo',
                       'glpat-demo', 'xoxp-demo', 'AKIA'+'A'*16, 'ASIA'+'B'*16,
                       'token:sample', 'secret:sample', 'path/gho_demo']:
            for keys in [[key] for key in self.fields] + [list(self.fields)]:
                args = dict(self.fields, **dict.fromkeys(keys, sample))
                with self.assertRaisesRegex(ValueError, '^invalid identifier$'):
                    describe_operation_target_evidence(**args, receipt=dict(args, durableReceipt='rcpt-9'))
            result = describe_operation_target_evidence(**self.fields, receipt=dict(self.fields, durableReceipt=sample))
            self.assertEqual(result, dict(self.fields, receipt='unknown', status='unknown', verified=False))

    def test_opaque_references(self):
        for sample in ['rcpt-9', '12345678-1234-1234-1234-123456789abc', 'sha256:'+'a'*64]:
            result = describe_operation_target_evidence(**self.fields, receipt=dict(self.fields, durableReceipt=sample))
            self.assertEqual(result['receipt'], sample)
            self.assertFalse(result['verified'])
            self.assertEqual(result['status'], 'unverified')


if __name__ == '__main__':
    unittest.main()
